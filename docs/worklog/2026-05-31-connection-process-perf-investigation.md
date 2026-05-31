# 2026-05-31 — Generation scaling investigation (connection reuse + process lifecycle)

## Trigger
A full 14-day `vmg-phishing-ransomware-14d` generation (120 users / 150 systems,
4 formats) failed to complete — it ran ~10h wall and only reached sim day-1 ~21:30,
then died with no `GROUND_TRUTH.md` (orphaned ~951 MB Windows event spool). Goal of
this effort: find out *why* generation scales so poorly and fix what's fixable.

## Method
Measured wall-clock scaling on identical full-scale runs varying only the time
window (warmup held at 1h):

| window | wall | events | notes |
|--------|------|--------|-------|
| 1h | ~30s | 66k | |
| 2h | ~57s | 160k | |
| 4h | ~370–430s | 448k | hours 3-4 cost ~10–12× the 2nd hour |
| 8h | 6,423s (107m) | — | used to observe steady state |

cProfile (main-thread only) localized hotspots; per-sim-hour bucketing of the eCAR
output (`object`/`action`/`timestamp_ms`) characterized event-creation growth.

## Findings

### Problem 1 — real O(n²) bug (FIXED)
`ActivityGenerator._connection_tuple_recently_used` (generator.py) did a full linear
scan of `StateManager.state.open_connections` on **every** ephemeral-port allocation,
and `_allocate_ephemeral_port` calls it up to 128× per connection. As open connections
accumulate, connection setup becomes O(connections²). cProfile: 23.45s self-time at a
2h window (#1 by self-time), parent `_execute_network_connection_bundle` ~35% of total.

**Fix:** index `open_connections` by normalized 5-tuple in `StateManager`
(`_open_connections_by_tuple`, maintained on open/close/sweep under the lock);
`get_open_connections_for_tuple()` makes the reuse check O(matches). Verified:
the function dropped 23.45s → 0.04s self-time; output byte-identical (behavior-preserving).

### Problem 2 — NOT a bug (warm-up ramp, mis-diagnosed twice)
Initial hypothesis (process create:terminate imbalance → unbounded `running_processes`)
was **disproven**: changing stale-process termination changed neither connection count
nor scaling. Re-bucketing per sim-hour and per image revealed the "superlinearity" in
1–4h windows is the **morning activation ramp** — at sim-start nobody is logged in;
over the first hours users come online and their persistent agents (VPN/GlobalProtect,
Zscaler, cloud-sync, Slack, DB clients) spin up from near-zero. The 8h run shows it
**plateaus by ~hour 5**: terminations catch up to creates (net→~0), active set levels
at ~8,500, connections plateau at ~55–61k/hr. After warm-up the engine is **linear**.

Practical consequence: the 14-day full-scale dataset is intractable purely by **volume**,
not by any defect — steady state ≈ 55k connections + ~65k events per sim-hour and
~13 min wall per sim-hour ⇒ ~22M events / tens of GB / ~70+ wall-hours over 14 days.
To produce a usable dataset, **re-scope** (shorter window, fewer hosts, or `--formats`
subset) or run multi-day with `caffeinate`.

### Process-lifecycle correctness improvement (kept, does not affect scaling)
While investigating P-2, `BaselineMixin._terminate_stale_processes` was hardened:
deterministic termination once a process passes its target lifetime (removed the
0.72/hr probabilistic survivor tail), OS-aware finite lifetimes for **Linux**
processes (previously Windows-only → Linux non-core processes were effectively
immortal), and a synthetic-actor fallback so `_find_actor`→None no longer aborts
termination (a prior silent-leak path). Still emits real `process_termination` events
(no silent drops). This is a correctness fix, not a scaling fix.

## Outcome / handoff
- Committed on branch `perf/connection-index-and-process-lifecycle`.
- Open follow-up: a genuine (smaller) secondary contributor is long-lived foreground
  apps being re-spawned ~once/user/hour in `execute_baseline_activity`; it is masked
  by the plateau here but could add a slow secular climb on very long runs. If pursued,
  it needs its own ISC + realism review (real users do open multiple windows) — not
  attempted here.
- Largest valid dataset currently on disk: `/tmp/eforge-p2-8h/` (8 sim-hours, all
  formats, GROUND_TRUTH present). Two invalid 1.2 GB partial runs sit under
  `scenarios/vmg-phishing-ransomware-14d/{data,data.failed-20260530}/` (gitignored).

## Code review outcome (3-stream review of this branch)
Reviewed via parallel streams (pr-review-toolkit, superpowers, Codex/GPT-5.5).
Consensus: the 5-tuple index is correct (all three `open_connections` mutation
sites maintained under the lock; key fields immutable post-open; byte-identical
output) and the lifecycle change upholds determinism / OS-awareness. Round-1 fixes
landed in this branch:

- **Test correctness:** the two stale-cleanup tests monkeypatched `_get_rng`, which
  the cleanup path no longer calls — a dead no-op that let them pass for the wrong
  reason. Rewrote them to assert deterministic termination directly.
- **Latent crash guarded:** `_find_actor` / the synthetic-actor fallback build a
  `User(username=...)` that raises on owners violating the username pattern
  (`LOCAL SERVICE`, `NETWORK SERVICE`, `NT AUTHORITY\\SYSTEM`). Currently unreachable
  (only `svchost.exe` gets spaced owners and it's filtered by `system_patterns`), but
  the now-deterministic cleanup increases exposure. Added a `_VALID_ACTOR_USERNAME`
  guard that skips unmappable owners, plus a regression test.

Accepted-as-is design decisions (deliberate, not oversights):

- **Baseline noise shifts** because the 0.72/0.95 probabilistic survivor tail is gone;
  every eligible non-system process now terminates promptly past its target lifetime.
  Call this out at the next `dev→main` CHANGELOG bump for downstream dataset consumers.
- **Linux "unbounded foreground" sentinels** (`tail -f`, `watch`, `--follow`,
  `code/codium` → `_linux_foreground_lifetime()` returns `None`) now receive a finite
  10m–10h stale lifetime instead of running to session end. Accepted: such procs are
  rare in baseline and finalized foreground lifetimes dominate; not worth special-casing.
- **System/service-owned terminations** keep the user-attributed
  `generate_process_termination()` path rather than routing through
  `generate_system_process_termination()`. Left for a future evidence-semantics pass.

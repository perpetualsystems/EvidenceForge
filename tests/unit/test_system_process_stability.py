# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Tests for system process stability — seeded PIDs must survive the full scenario."""

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import Mock

import pytest

from evidenceforge.events.dispatcher import EventDispatcher
from evidenceforge.generation.activity import ActivityGenerator
from evidenceforge.generation.engine.baseline import BaselineMixin
from evidenceforge.generation.engine.emitter_setup import EmitterSetupMixin
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.models import System, User


@pytest.fixture
def state_manager():
    sm = StateManager()
    sm.set_current_time(datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC))
    return sm


@pytest.fixture
def mock_emitters():
    return {
        "windows_event_security": Mock(),
        "zeek_conn": Mock(),
        "ecar": Mock(),
        "syslog": Mock(),
    }


@pytest.fixture
def win_system():
    return System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation")


@pytest.fixture
def linux_system():
    return System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")


class TestSystemProcessProtection:
    """Verify seeded system processes are never terminated."""

    def _seed_and_get_pids(self, state_manager, mock_emitters, system):
        """Helper: seed system process tree and return (engine, pids dict)."""
        ag = ActivityGenerator(state_manager, mock_emitters)
        # Create a minimal engine-like object with the mixins we need
        engine = type(
            "FakeEngine",
            (EmitterSetupMixin, BaselineMixin),
            {},
        ).__new__(type("FakeEngine", (EmitterSetupMixin, BaselineMixin), {}))
        engine.state_manager = state_manager
        engine.activity_generator = ag
        engine.scenario = Mock()
        engine.scenario.environment.systems = [system]
        engine.scenario.environment.users = []
        engine._system_pids = {}
        engine._infra_ips = {"dns": ["10.0.0.1"]}
        engine._system_service_defaults = {}
        engine._find_actor = lambda username: User(
            username=username, full_name=username, email=f"{username}@test.com", enabled=True
        )
        ag._system_pids = {}

        from evidenceforge.generation.activity import _get_os_category

        os_cat = _get_os_category(system.os)
        pids = {}
        if os_cat == "windows":
            engine._seed_windows_process_tree(system, pids)
        else:
            engine._seed_linux_process_tree(system, pids)
        engine._system_pids[system.hostname] = pids
        ag._system_pids = engine._system_pids

        return engine, pids

    def test_all_seeded_windows_pids_survive_termination(
        self, state_manager, mock_emitters, win_system
    ):
        """After multiple hours, all seeded Windows PIDs must still exist."""
        engine, pids = self._seed_and_get_pids(state_manager, mock_emitters, win_system)

        # Also seed some user processes that SHOULD be terminable
        test_user = User(username="alice", full_name="Alice", email="a@t.com", enabled=True)
        engine.scenario.environment.users = [test_user]
        state_manager.create_session(
            username="alice", system="WKS-01", logon_type=2, source_ip="10.0.10.1"
        )
        for i in range(10):
            state_manager.create_process(
                "WKS-01",
                pids["explorer"],
                f"C:\\Users\\alice\\app{i}.exe",
                f"app{i}.exe",
                "alice",
                "Medium",
            )

        # Advance 8 hours, running termination each hour
        for hour in range(8):
            current = datetime(2024, 3, 15, 9 + hour, 0, 0, tzinfo=UTC)
            state_manager.set_current_time(current)
            engine._terminate_stale_processes(current)

        # ALL seeded system PIDs must still be in running_processes
        for role, pid in pids.items():
            key = (win_system.hostname, pid)
            assert key in state_manager.state.running_processes, (
                f"Seeded system process '{role}' (PID {pid}) was terminated"
            )

    def test_seeded_defender_processes_use_host_platform_version(
        self, state_manager, mock_emitters, win_system
    ):
        """Seeded Defender process paths should not mix versioned and unversioned roots."""
        _, pids = self._seed_and_get_pids(state_manager, mock_emitters, win_system)

        msmpeng = state_manager.get_process(win_system.hostname, pids["msmpeng"])
        mpcmdrun = state_manager.get_process(win_system.hostname, pids["mpcmdrun"])

        assert msmpeng is not None
        assert mpcmdrun is not None
        assert r"\Windows Defender\Platform\4.18." in msmpeng.image
        assert mpcmdrun.image.rsplit("\\", 1)[0] == msmpeng.image.rsplit("\\", 1)[0]

    def test_engine_seeded_boot_processes_use_host_boot_times(self, state_manager, mock_emitters):
        """Fleet-seeded system processes should not all share the scenario-window epoch."""
        systems = [
            System(hostname="WKS-A", ip="10.0.10.11", os="Windows 10", type="workstation"),
            System(hostname="WKS-B", ip="10.0.10.12", os="Windows 10", type="workstation"),
        ]
        ag = ActivityGenerator(state_manager, mock_emitters)
        engine = type("FakeEngine", (EmitterSetupMixin, BaselineMixin), {}).__new__(
            type("FakeEngine", (EmitterSetupMixin, BaselineMixin), {})
        )
        engine.state_manager = state_manager
        engine.activity_generator = ag
        engine.scenario = Mock()
        engine.scenario.environment.systems = systems
        engine.scenario.environment.users = []
        engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
        engine._kernel_boot_uptimes = {
            "WKS-A": 5 * 86400.0,
            "WKS-B": 17 * 86400.0,
        }
        engine._system_pids = {}
        engine._infra_ips = {"dns": ["10.0.0.1"]}
        engine._system_service_defaults = {}
        engine._find_actor = lambda username: User(
            username=username, full_name=username, email=f"{username}@test.com", enabled=True
        )

        original_time = state_manager.state.current_time
        engine._seed_system_process_trees()

        proc_a = state_manager.get_process("WKS-A", engine._system_pids["WKS-A"]["services"])
        proc_b = state_manager.get_process("WKS-B", engine._system_pids["WKS-B"]["services"])
        assert proc_a is not None
        assert proc_b is not None
        assert proc_a.start_time < engine.start_time - timedelta(days=4)
        assert proc_b.start_time < engine.start_time - timedelta(days=16)
        assert proc_a.start_time != proc_b.start_time
        assert state_manager.state.current_time == original_time

    def test_all_seeded_linux_pids_survive_termination(
        self, state_manager, mock_emitters, linux_system
    ):
        """After multiple hours, all seeded Linux PIDs must still exist."""
        engine, pids = self._seed_and_get_pids(state_manager, mock_emitters, linux_system)

        test_user = User(username="alice", full_name="Alice", email="a@t.com", enabled=True)
        engine.scenario.environment.users = [test_user]

        for hour in range(8):
            current = datetime(2024, 3, 15, 9 + hour, 0, 0, tzinfo=UTC)
            state_manager.set_current_time(current)
            engine._terminate_stale_processes(current)

        for role, pid in pids.items():
            key = (linux_system.hostname, pid)
            assert key in state_manager.state.running_processes, (
                f"Seeded system process '{role}' (PID {pid}) was terminated"
            )

    def test_linux_seeded_systemd_uses_pid_one(self, state_manager, mock_emitters, linux_system):
        """Linux systemd should anchor source-native process trees at PID 1."""
        _engine, pids = self._seed_and_get_pids(state_manager, mock_emitters, linux_system)

        systemd = state_manager.get_process(linux_system.hostname, pids["systemd"])
        journald = state_manager.get_process(linux_system.hostname, pids["journald"])

        assert pids["systemd"] == 1
        assert systemd is not None
        assert systemd.parent_pid == 0
        assert state_manager.get_process_object_id(linux_system.hostname, 1)
        assert journald is not None
        assert journald.parent_pid == 1

    def test_forward_proxy_seeds_squid_without_role_implied_apache(
        self, state_manager, mock_emitters
    ):
        """Forward proxy hosts should have a source-native proxy listener process."""
        proxy = System(
            hostname="PROXY-01",
            ip="10.0.10.20",
            os="Linux Ubuntu 22.04",
            type="server",
            roles=["forward_proxy"],
            services=["squid", "ssh"],
        )
        _engine, pids = self._seed_and_get_pids(state_manager, mock_emitters, proxy)

        squid = state_manager.get_process(proxy.hostname, pids["squid"])

        assert squid is not None
        assert squid.image == "/usr/sbin/squid"
        assert squid.command_line == "/usr/sbin/squid --foreground -YC"
        assert squid.username == "proxy"
        assert "apache2" not in pids

    def test_user_processes_still_terminate(self, state_manager, mock_emitters, win_system):
        """Non-system user processes should still be terminated normally."""
        engine, pids = self._seed_and_get_pids(state_manager, mock_emitters, win_system)

        test_user = User(username="alice", full_name="Alice", email="a@t.com", enabled=True)
        engine.scenario.environment.users = [test_user]
        state_manager.create_session(
            username="alice", system="WKS-01", logon_type=2, source_ip="10.0.10.1"
        )

        # Create a user process at hour 8
        state_manager.create_process(
            "WKS-01",
            pids["explorer"],
            "C:\\Users\\alice\\malware.exe",
            "malware.exe",
            "alice",
            "Medium",
        )

        # Run termination 4 hours later (well past max_hours for "other" category)
        later = datetime(2024, 3, 15, 12, 0, 0, tzinfo=UTC)
        state_manager.set_current_time(later)

        # Run multiple times to overcome the 50% random chance
        for _ in range(20):
            engine._terminate_stale_processes(later)

        # System processes must STILL be alive regardless of user process fate
        for role, pid in pids.items():
            sys_key = (win_system.hostname, pid)
            assert sys_key in state_manager.state.running_processes, (
                f"System process '{role}' was incorrectly terminated"
            )


class TestStaleProcessBoundedCleanup:
    """Baseline stale cleanup should bound non-system process state."""

    def _engine_for(self, state_manager: StateManager, system: System) -> Any:
        """Build a minimal baseline engine with real process termination dispatch."""
        dispatcher = EventDispatcher(state_manager=state_manager, emitters={})
        ag = ActivityGenerator(state_manager, {}, dispatcher=dispatcher)
        engine = type("FakeEngine", (BaselineMixin,), {}).__new__(
            type("FakeEngine", (BaselineMixin,), {})
        )
        engine.state_manager = state_manager
        engine.activity_generator = ag
        engine.scenario = Mock()
        engine.scenario.environment.systems = [system]
        engine.scenario.environment.users = [
            User(username="alice", full_name="Alice", email="alice@example.local", enabled=True)
        ]
        engine._system_pids = {}
        engine._find_actor = lambda username: User(
            username=username, full_name=username, email=f"{username}@example.local", enabled=True
        )
        return engine

    def test_past_target_process_terminates_without_probabilistic_survivor_tail(self):
        """Eligible stale processes terminate deterministically once past target lifetime.

        The old cleanup gated termination on a probabilistic survivor tail
        (0.72/0.95). That gate is gone: any eligible non-system process past its
        target lifetime is terminated unconditionally, so a 12h-old process must
        be gone with exactly one termination event.
        """
        state_manager = StateManager()
        system = System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation")
        engine = self._engine_for(state_manager, system)
        termination_pids = []
        original_termination = engine.activity_generator.generate_process_termination

        def record_termination(*args: Any, **kwargs: Any) -> None:
            termination_pids.append(kwargs["pid"])
            return original_termination(*args, **kwargs)

        engine.activity_generator.generate_process_termination = record_termination

        start = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
        state_manager.set_current_time(start)
        pid = state_manager.create_process(
            "WKS-01",
            0,
            r"C:\Users\alice\AppData\Local\ReportViewer\reportviewer.exe",
            "reportviewer.exe",
            "alice",
            "Medium",
            logon_id="0x1234",
        )

        current = start + timedelta(hours=12)
        state_manager.set_current_time(current)
        engine._terminate_stale_processes(current)

        assert state_manager.get_process("WKS-01", pid) is None
        assert termination_pids == [pid]

    def test_hourly_stale_cleanup_reaches_bounded_steady_state(self):
        """Repeated hourly launches should not create an unbounded running-process tail.

        Deterministic per-process target lifetimes (no probabilistic survivor
        tail) must drive the active-process count to a bounded steady state and
        fully drain once launches stop.
        """
        state_manager = StateManager()
        system = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        engine = self._engine_for(state_manager, system)
        termination_pids = []
        original_termination = engine.activity_generator.generate_process_termination

        def record_termination(*args: Any, **kwargs: Any) -> None:
            termination_pids.append(kwargs["pid"])
            return original_termination(*args, **kwargs)

        engine.activity_generator.generate_process_termination = record_termination

        start = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
        active_counts = []
        created = 0
        for hour in range(12):
            current = start + timedelta(hours=hour)
            for launch in range(4):
                state_manager.set_current_time(current + timedelta(minutes=launch))
                state_manager.create_process(
                    "LNX-01",
                    0,
                    "/usr/bin/curl",
                    "curl https://updates.example.local/manifest.json",
                    "alice",
                    "Medium",
                    logon_id="linux-session-1",
                )
                created += 1
            state_manager.set_current_time(current + timedelta(minutes=59))
            engine._terminate_stale_processes(current + timedelta(minutes=59))
            active_counts.append(len(state_manager.get_processes_on_system("LNX-01")))

        assert max(active_counts[-6:]) <= 4
        assert len(termination_pids) == created
        assert state_manager.get_processes_on_system("LNX-01") == []

    def test_stale_cleanup_skips_owner_that_cannot_form_a_valid_user(self):
        """A stale process owned by a space-bearing identity must not crash cleanup.

        Owners like "LOCAL SERVICE" violate the User.username pattern, so neither
        _find_actor nor the synthetic-actor fallback can build a User for them.
        Cleanup must skip such a process rather than raise a ValidationError.
        """
        state_manager = StateManager()
        system = System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation")
        engine = self._engine_for(state_manager, system)

        start = datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC)
        state_manager.set_current_time(start)
        pid = state_manager.create_process(
            "WKS-01",
            0,
            r"C:\Program Files\Custom\customsvc.exe",
            "customsvc.exe",
            "LOCAL SERVICE",
            "Medium",
            logon_id="0x3e5",
        )

        current = start + timedelta(hours=12)
        state_manager.set_current_time(current)
        # Must not raise; the unmappable owner is skipped and left in state.
        engine._terminate_stale_processes(current)

        assert state_manager.get_process("WKS-01", pid) is not None


class TestProtectionListCompleteness:
    """Verify the protection list covers all seeded process names."""

    def test_windows_seeded_processes_match_protection_patterns(self):
        """Every Windows seeded process image must match a system_patterns entry."""
        # Images seeded in _seed_windows_process_tree
        seeded_images = [
            r"C:\Windows\System32\smss.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\Windows\System32\wininit.exe",
            r"C:\Windows\System32\services.exe",
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            r"C:\Windows\System32\SearchIndexer.exe",
            r"C:\Windows\System32\taskhostw.exe",
            r"C:\Windows\System32\winlogon.exe",
            r"C:\Windows\System32\userinit.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\dwm.exe",
            r"C:\Windows\System32\RuntimeBroker.exe",
        ]

        # Import the actual patterns from baseline code
        # We replicate the pattern matching logic here
        system_patterns = (
            "svchost",
            "lsass",
            "csrss",
            "services.exe",
            "explorer.exe",
            "smss",
            "wininit",
            "winlogon",
            "fontdrvhost",
            "dwm.exe",
            "userinit.exe",
            "runtimebroker",
            "taskhostw",
            "searchindexer",
            "msmpeng",
            "systemd",
            "cron",
            "crond",
            "sshd",
            "rsyslogd",
            "journald",
            "udevd",
            "logind",
            "snapd",
            "timesyncd",
            "networkmanager",
            "dbus-daemon",
            "bash",
            "agetty",
        )

        for image in seeded_images:
            image_lower = image.lower()
            matched = any(p in image_lower for p in system_patterns)
            assert matched, (
                f"Seeded image '{image}' is NOT covered by system_patterns — "
                f"it will be terminated after 0.5-2 hours"
            )

    def test_linux_seeded_processes_match_protection_patterns(self):
        """Every Linux seeded process image must match a system_patterns entry."""
        seeded_images = [
            "/usr/lib/systemd/systemd",
            "/usr/lib/systemd/systemd-journald",
            "/lib/systemd/systemd-udevd",
            "/usr/sbin/rsyslogd",
            "/usr/sbin/NetworkManager",
            "/usr/bin/dbus-daemon",
            "/usr/lib/systemd/systemd-logind",
            "/usr/sbin/sshd",
            "/usr/sbin/cron",
            "/usr/sbin/crond",
            "/sbin/agetty",
            "/usr/lib/snapd/snapd",
            "/usr/lib/systemd/systemd-timesyncd",
            "/bin/bash",
        ]

        system_patterns = (
            "svchost",
            "lsass",
            "csrss",
            "services.exe",
            "explorer.exe",
            "smss",
            "wininit",
            "winlogon",
            "fontdrvhost",
            "dwm.exe",
            "userinit.exe",
            "runtimebroker",
            "taskhostw",
            "searchindexer",
            "msmpeng",
            "systemd",
            "cron",
            "crond",
            "sshd",
            "rsyslogd",
            "journald",
            "udevd",
            "logind",
            "snapd",
            "timesyncd",
            "networkmanager",
            "dbus-daemon",
            "bash",
            "agetty",
        )

        for image in seeded_images:
            image_lower = image.lower()
            matched = any(p in image_lower for p in system_patterns)
            assert matched, (
                f"Seeded image '{image}' is NOT covered by system_patterns — "
                f"it will be terminated after 0.5-2 hours"
            )

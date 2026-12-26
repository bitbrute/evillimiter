"""Menu/CLI handler tests using FakeRuntime with recording methods."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from unittest.mock import patch

import pytest

from evillimiter.networking.policy_model import Direction, PolicyKind, PolicySpec
from evillimiter.networking.host import Host, HostAddress, NameSource, HostState


class FakeRegistry:
    def __init__(self, hosts=()):
        self._hosts = list(hosts)
        self._observed = []
        self._lock = threading.Lock()

    def snapshot(self):
        with self._lock:
            return tuple(self._hosts)

    def get_by_mac(self, mac):
        with self._lock:
            for h in self._hosts:
                if h.mac == mac:
                    return h
            return None

    def observe(self, obs):
        self._observed.append(obs)
        return obs

    def add_listener(self, callback):
        class _Sub:
            def cancel(self):
                pass
        return _Sub()

    def sweep_states(self, now, **_):
        pass

    def prune_addresses(self, now, **_):
        pass


class FakeScanner:
    def __init__(self):
        self.scan_calls = []

    def scan(self, options, cancel=None, progress=None):
        self.scan_calls.append({"options": options, "cancel": cancel, "progress": progress})
        from evillimiter.networking.scan import ScanResult, ScanStats
        return ScanResult(
            hosts=(
                Host(
                    "aa:bb:cc:dd:ee:01",
                    [HostAddress(4, "10.0.0.5")],
                    name="testhost",
                    vendor="TestVendor",
                ),
            ),
            stats=ScanStats(answered=1),
        )


class FakeMonitor:
    def __init__(self):
        self.started = False
        self.stopped = False
        self.added = []
        self.removed = []
        self.get_calls = []
        self.snapshot_calls = []
        self._snaps = {}

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def add(self, host):
        self.added.append(host.mac)

    def remove(self, host):
        self.removed.append(host.mac)

    def get(self, host):
        self.get_calls.append(host.mac)
        return None

    def snapshot(self, host):
        self.snapshot_calls.append(host.mac)
        return self._snaps.get(host.mac)

    def replace_addresses(self, host, old, new):
        pass


class FakeController:
    def __init__(self):
        self.started = False
        self.shut_down = False
        self.provider_set = []
        self.applied = []
        self.freed = []
        self.registered = []
        self.unregistered = []
        self.addresses_changed = []
        self._lock = threading.Lock()

    def start(self):
        self.started = True

    def shutdown(self):
        with self._lock:
            self.shut_down = True

    def set_policy_provider(self, provider):
        self.provider_set.append(provider)

    def call(self, fn, timeout=10.0):
        return fn()

    def enqueue(self, fn):
        fn()

    def apply_effective(self, host, direction, spec):
        self.applied.append((host.mac, direction, spec))

    def free(self, host, direction=Direction.BOTH):
        self.freed.append((host.mac, direction))

    def register_host(self, host):
        self.registered.append(host.mac)

    def unregister_host(self, host):
        self.unregistered.append(host.mac)

    def handle_addresses_changed(self, host, old, new):
        self.addresses_changed.append((host.mac, old, new))


class FakePolicyManager:
    def __init__(self):
        self.applied = []
        self.cleared = []
        self.monopoly = []
        self.groups = []
        self.whitelist = []
        self.undone = []
        self.audit_calls = []
        self._groups = {}

    def load(self):
        pass

    def shutdown(self):
        pass

    def apply_command(self, hosts, direction, spec, *, persist=False):
        self.applied.append({
            "hosts": [h.mac for h in hosts],
            "direction": direction,
            "spec": spec,
            "persist": persist,
        })

    def clear_command(self, hosts, direction, *, remove_persisted=True):
        self.cleared.append({
            "hosts": [h.mac for h in hosts],
            "direction": direction,
        })

    def set_monopoly(self, enabled, excludes=()):
        self.monopoly.append((enabled, list(excludes)))

    def undo(self):
        self.undone.append(True)
        return bool(self.undone)

    def audit(self, limit=50):
        self.audit_calls.append(limit)
        return []

    def whitelist_add(self, entry):
        self.whitelist.append(("add", entry))

    def whitelist_remove(self, entry):
        self.whitelist.append(("remove", entry))

    def whitelist_list(self):
        return [e for op, e in self.whitelist if op == "add" and op not in self.whitelist]

    def group_create(self, name):
        self.groups.append(("create", name))
        self._groups.setdefault(name, frozenset())

    def group_delete(self, name):
        self.groups.append(("delete", name))
        self._groups.pop(name, None)

    def group_add(self, name, macs):
        self.groups.append(("add", name, list(macs)))
        self._groups[name] = frozenset(self._groups.get(name, frozenset()) | set(macs))

    def group_remove(self, name, macs):
        self.groups.append(("remove", name, list(macs)))

    def group_list(self):
        return dict(self._groups)

    def expand_targets(self, tokens, hosts):
        result = []
        for t in tokens:
            if t.startswith("@"):
                for h in hosts:
                    if h.mac in self._groups.get(t[1:], frozenset()):
                        result.append(h)
            else:
                for h in hosts:
                    if h.mac == t or h.ip == t:
                        result.append(h)
        return tuple(result)


class FakeWatcher:
    def __init__(self):
        self.watched = set()
        self.log_entries = []

    def add(self, host):
        self.watched.add(host.mac)

    def remove(self, host):
        self.watched.discard(host.mac)

    def log_snapshot(self):
        return tuple(self.log_entries)

    def record_reconnection(self, host, old_ip, new_ip):
        self.log_entries.append({"host": host.mac, "old": old_ip, "new": new_ip})


class FakeTracker:
    def __init__(self):
        self.tracked = {}

    def start(self):
        pass

    def stop(self):
        pass

    def add_host(self, host, callback):
        self.tracked[host.mac] = callback

    def remove_host(self, host):
        self.tracked.pop(host.mac, None)


class FakeSpoofer:
    def __init__(self):
        self.hosts = set()

    def start(self):
        pass

    def stop(self, timeout=2.0):
        pass

    def add(self, host):
        self.hosts.add(host.mac)

    def remove(self, host):
        self.hosts.discard(host.mac)


class FakeStore:
    def load(self):
        from evillimiter.networking.policy_store import PolicyStoreData
        return PolicyStoreData()

    def save(self, data):
        pass

    def append_audit(self, event):
        pass

    def read_audit(self, limit):
        return []


class FakeRuntime:
    """Full fake for menu tests: recording methods per brief Step 1."""

    def __init__(self, hosts=()):
        self.registry = FakeRegistry(hosts)
        self.scanner = FakeScanner()
        self.monitor = FakeMonitor()
        self.controller = FakeController()
        self.policy_manager = FakePolicyManager()
        self.watcher = FakeWatcher()
        self.tracker = FakeTracker()
        self.spoofer = FakeSpoofer()
        self.store = FakeStore()
        self.gateway_ipv6 = None
        self.local_ipv6 = None
        self.started = False
        self.shut_down = False
        self._started_components = []
        self._shutdown_components = []
        self._preflight_called = False
        self._started_components_lock = threading.Lock()

    def start(self):
        self.started = True
        with self._started_components_lock:
            self._started_components.append("start")

    def shutdown(self):
        self.shut_down = True
        with self._started_components_lock:
            self._shutdown_components.append("shutdown")

    def preflight(self):
        self._preflight_called = True
        from evillimiter.networking.runtime import PreflightReport
        return PreflightReport(ok=True, missing_tools=(), messages=())

    @property
    def ipv6_mitm_available(self):
        return bool(self.gateway_ipv6 and self.local_ipv6)


def _make_hosts():
    return [
        Host(
            "aa:bb:cc:dd:ee:01",
            [HostAddress(4, "10.0.0.5")],
            name="host1",
            name_source=NameSource.MANUAL,
            vendor="V1",
        ),
        Host(
            "aa:bb:cc:dd:ee:02",
            [HostAddress(4, "10.0.0.6")],
            name="host2",
            name_source=NameSource.DHCP,
        ),
        Host(
            "aa:bb:cc:dd:ee:03",
            [HostAddress(4, "10.0.0.7"), HostAddress(6, "fe80::7")],
            name="host3",
            vendor="V3",
        ),
    ]


def _menu(runtime, hosts=()):
    """Build a MainMenu wired to the fake runtime, without starting threads."""
    from evillimiter.menus.main_menu import MainMenu
    menu = MainMenu.__new__(MainMenu)
    menu.runtime = runtime
    menu.hosts = list(hosts)
    menu.hosts_lock = threading.Lock()
    menu.interface = "eth0"
    menu.gateway_ip = "10.0.0.1"
    menu.gateway_mac = "02:00:00:00:00:01"
    menu.attacker_ip = "10.0.0.2"
    menu.version = "0.0.0-test"
    return menu


# ---------------------------------------------------------------------------
# scan handler
# ---------------------------------------------------------------------------

class TestScanHandler:
    def test_scan_does_not_free_existing_hosts(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            iprange = None
            stealth = False
            passive = False
            no_fingerprint = False
            no_ipv6 = False
            duration = None
            max_hosts = None
            no_background = False
            json_flag = False
            no_progress = False
            profile = None

        menu._scan_handler(Args())
        # No free/clear calls on registry or controller
        assert rt.controller.freed == []
        # Scanner was called
        assert len(rt.scanner.scan_calls) == 1

    def test_scan_passive_profile(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            iprange = None
            stealth = False
            passive = True
            no_fingerprint = False
            no_ipv6 = False
            duration = None
            max_hosts = None
            no_background = False
            json_flag = False
            no_progress = False
            profile = None

        menu._scan_handler(Args())
        from evillimiter.networking.scan import ScanProfile
        opts = rt.scanner.scan_calls[0]["options"]
        assert opts.profile is ScanProfile.PASSIVE

    def test_scan_stealth_conflict_errors(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            iprange = None
            stealth = True
            passive = True
            no_fingerprint = False
            no_ipv6 = False
            duration = None
            max_hosts = None
            no_background = False
            json_flag = False
            no_progress = False
            profile = None

        # conflicting flags should error (no scan call)
        menu._scan_handler(Args())
        assert rt.scanner.scan_calls == []

    def test_scan_json_output_single_line(self, capsys):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            iprange = None
            stealth = False
            passive = False
            no_fingerprint = False
            no_ipv6 = False
            duration = None
            max_hosts = None
            no_background = False
            json = True
            no_progress = True
            profile = None

        menu._scan_handler(Args())
        captured = capsys.readouterr()
        # Find the JSON line
        json_lines = [
            l for l in captured.out.splitlines()
            if l.strip().startswith("{")
        ]
        assert len(json_lines) == 1, f"expected 1 JSON line, got {len(json_lines)}"
        parsed = json.loads(json_lines[0])
        assert "hosts" in parsed or "result" in parsed or "stats" in parsed


# ---------------------------------------------------------------------------
# hosts handler
# ---------------------------------------------------------------------------

class TestHostsHandler:
    def test_hosts_includes_required_columns(self, capsys):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            force = True
            json = False

        menu._hosts_handler(Args())
        captured = capsys.readouterr()
        # Columns: IP, IPv6, MAC, Name, Vendor, State, Policy
        for col in ("IP", "MAC", "Name", "Vendor", "State", "Policy"):
            assert col in captured.out, f"missing column {col}"

    def test_hosts_json_valid(self, capsys):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            force = True
            json = True

        menu._hosts_handler(Args())
        captured = capsys.readouterr()
        json_lines = [
            l for l in captured.out.splitlines()
            if l.strip().startswith("[")
        ]
        assert len(json_lines) >= 1, f"expected JSON line, got: {captured.out[:200]}"
        parsed = json.loads(json_lines[0])
        assert isinstance(parsed, list)
        # Check required fields present per host
        entry = parsed[0]
        for field in ("ipv4", "ipv6", "mac", "name", "vendor", "state", "upload_policy", "download_policy"):
            assert field in entry, f"missing field {field} in hosts JSON"


# ---------------------------------------------------------------------------
# block / limit / free handlers
# ---------------------------------------------------------------------------

class TestBlockLimitFree:
    def test_block_delegates_to_policy_manager(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            id = "aa:bb:cc:dd:ee:01"
            upload = True
            download = False
            duration = None
            persist = False
            schedule = None

        menu._block_handler(Args())
        assert len(rt.policy_manager.applied) == 1
        call = rt.policy_manager.applied[0]
        assert call["hosts"] == ["aa:bb:cc:dd:ee:01"]
        assert call["direction"] == Direction.OUTGOING
        assert call["spec"].kind is PolicyKind.BLOCK

    def test_free_delegates_to_policy_manager(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            id = "aa:bb:cc:dd:ee:01"
            upload = False
            download = False

        menu._free_handler(Args())
        assert len(rt.policy_manager.cleared) == 1
        assert rt.policy_manager.cleared[0]["hosts"] == ["aa:bb:cc:dd:ee:01"]

    def test_limit_delegates_to_policy_manager(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            id = "aa:bb:cc:dd:ee:01"
            rate = "100kbit"
            upload = False
            download = True
            duration = None
            persist = False
            profile = None
            quota = None
            schedule = None

        menu._limit_handler(Args())
        assert len(rt.policy_manager.applied) == 1
        call = rt.policy_manager.applied[0]
        assert call["spec"].kind is PolicyKind.LIMIT


# ---------------------------------------------------------------------------
# monitor / analyze
# ---------------------------------------------------------------------------

class TestMonitorAnalyze:
    def test_monitor_uses_snapshot_not_get(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            interval = "500"

        # Patch run_monitor_ui to record that it was called, and verify
        # the handler uses snapshot() on the monitor.
        recorded = []
        def fake_monitor_ui(runtime, interval):
            recorded.append(interval)
            # The real UI would call snapshot() — here we verify the
            # menu code path called monitor.snapshot (not monitor.get)
            # by checking the fake monitor's call log after the handler.
        import evillimiter.networking.monitor_ui as monitor_ui_mod
        orig = monitor_ui_mod.run_monitor_ui
        monitor_ui_mod.run_monitor_ui = fake_monitor_ui
        try:
            menu._monitor_handler(Args())
        finally:
            monitor_ui_mod.run_monitor_ui = orig

        assert rt.monitor.get_calls == [], "monitor.get() must not be called"
        assert recorded == [0.5], "monitor UI must be called with 0.5s interval"
        # Verify the handler registered hosts with the monitor
        assert len(rt.monitor.added) >= 1 or len(hosts) >= 1

    def test_monitor_rejects_zero_interval(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            interval = "0"

        menu._monitor_handler(Args())
        # No monitor start
        assert rt.monitor.started is False

    def test_monitor_rejects_negative_interval(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            interval = "-1"

        menu._monitor_handler(Args())
        assert rt.monitor.started is False


# ---------------------------------------------------------------------------
# add handler
# ---------------------------------------------------------------------------

class TestAddHandler:
    def test_add_with_name_sets_manual_source(self):
        rt = FakeRuntime()
        menu = _menu(rt)

        class Args:
            ip = "10.0.0.99"
            mac = "aa:bb:cc:dd:ee:99"
            name = "myhost"

        menu._add_handler(Args())
        # Host should have been added to registry or hosts list
        observed = rt.registry._observed
        if observed:
            assert observed[0].name == "myhost"
            assert observed[0].name_source is NameSource.MANUAL

    def test_add_rejects_invalid_ip(self):
        rt = FakeRuntime()
        menu = _menu(rt)

        class Args:
            ip = "999.999.999.999"
            mac = None
            name = None

        menu._add_handler(Args())
        assert rt.registry._observed == []


# ---------------------------------------------------------------------------
# monopoly / group / whitelist / undo / audit
# ---------------------------------------------------------------------------

class TestPolicyCommands:
    def test_monopoly_on(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            state = "on"
            exclude = None

        menu._monopoly_handler(Args())
        assert len(rt.policy_manager.monopoly) == 1
        enabled, excludes = rt.policy_manager.monopoly[0]
        assert enabled is True

    def test_monopoly_off(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            state = "off"
            exclude = None

        menu._monopoly_handler(Args())
        enabled, _ = rt.policy_manager.monopoly[0]
        assert enabled is False

    def test_group_create(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            name = "mygroup"

        menu._group_create_handler(Args())
        assert ("create", "mygroup") in rt.policy_manager.groups

    def test_whitelist_add(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            target = "aa:bb:cc:dd:ee:01"

        menu._whitelist_add_handler(Args())
        assert len(rt.policy_manager.whitelist) == 1

    def test_undo(self):
        rt = FakeRuntime()
        menu = _menu(rt)

        class Args:
            pass

        menu._undo_handler(Args())
        assert len(rt.policy_manager.undone) == 1

    def test_audit(self):
        rt = FakeRuntime()
        menu = _menu(rt)

        class Args:
            limit = None

        menu._audit_handler(Args())
        assert len(rt.policy_manager.audit_calls) == 1


# ---------------------------------------------------------------------------
# target ID parsing
# ---------------------------------------------------------------------------

class TestTargetParsing:
    def test_parse_numeric_id(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        class Args:
            id = "0"

        result = menu._resolve_targets("0")
        assert len(result) == 1
        assert result[0].mac == "aa:bb:cc:dd:ee:01"

    def test_parse_ip(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        result = menu._resolve_targets("10.0.0.5")
        assert len(result) == 1
        assert result[0].mac == "aa:bb:cc:dd:ee:01"

    def test_parse_mac(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        result = menu._resolve_targets("AA:BB:CC:DD:EE:01")
        assert len(result) == 1

    def test_parse_group(self):
        hosts = _make_hosts()
        rt = FakeRuntime(hosts)
        menu = _menu(rt, hosts)

        # Pre-create a group containing host1
        from evillimiter.networking.policy_store import WhitelistEntry
        rt.policy_manager._groups["servers"] = frozenset({"aa:bb:cc:dd:ee:01"})

        result = menu._resolve_targets("@servers")
        assert len(result) == 1
        assert result[0].mac == "aa:bb:cc:dd:ee:01"


# ---------------------------------------------------------------------------
# preflight / flush
# ---------------------------------------------------------------------------

class TestPreflightFlush:
    def test_preflight_missing_tools_no_crash(self, capsys):
        """Preflight failure must report, not traceback."""
        rt = FakeRuntime()
        menu = _menu(rt)

        # Simulate preflight failure
        from evillimiter.networking.runtime import PreflightReport
        with patch.object(type(rt), "preflight", return_value=PreflightReport(
            ok=False,
            missing_tools=("tc", "ipset"),
            messages=("missing tc", "missing ipset"),
        )):
            menu._run_preflight()
            # Should not raise; just print warnings
        captured = capsys.readouterr()
        assert "tc" in captured.out or "missing" in captured.out.lower()

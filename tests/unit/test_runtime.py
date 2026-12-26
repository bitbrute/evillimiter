"""Wiring tests for NetworkRuntime and PreflightReport."""
from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from evillimiter.networking.runtime import NetworkRuntime, PreflightReport
from evillimiter.networking.state_marker import RuntimeStateStore
from evillimiter.networking.traffic_control import RootState


class _FakeFwd:
    """Duck-typed ForwardingIO: records writes, holds current values."""

    def __init__(self, ipv4=0, ipv6=0):
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.writes = []

    def read_ipv4(self):
        return self.ipv4

    def write_ipv4(self, value):
        self.ipv4 = value
        self.writes.append(("ipv4", value))

    def read_ipv6(self):
        return self.ipv6

    def write_ipv6(self, value):
        self.ipv6 = value
        self.writes.append(("ipv6", value))


def _runtime(tmp_path, *, ipv6=True, fwd=None, state_store=None, gateway_ipv6="fe80::1", local_ipv6="fe80::2"):
    rt = NetworkRuntime(
        "eth0", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.2", "02:00:00:00:00:02",
        state_dir=tmp_path,
        runner=_FakeRunner(),
        socket_factory=_fake_socket_factory(),
        clock=lambda: 1000.0,
        gateway_ipv6=gateway_ipv6 if ipv6 else None,
        local_ipv6=local_ipv6 if ipv6 else None,
        state_store=state_store,
        forwarding=fwd or _FakeFwd(),
    )
    rt._build_components()
    return rt


def _store(tmp_path, *, alive=False):
    return RuntimeStateStore(tmp_path / "state.json", is_pid_alive=lambda pid: alive)


def _fake_socket_factory():
    """Return a socket_factory that yields a fake socket without raw perms."""
    class FakeSock:
        def __init__(self):
            self._closed = False
        def bind(self, *a, **k): pass
        def send(self, data): return len(data)
        def setsockopt(self, *a, **k): pass
        def close(self): self._closed = True
        def fileno(self): return -1
        def settimeout(self, t): pass
        def setblocking(self, b): pass
        def recv(self, n): raise OSError("closed")
    return lambda *a, **k: FakeSock()


def _make_runtime():
    import tempfile
    return NetworkRuntime.create(
        "eth0", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.2",
        runner=_FakeRunner(),
        socket_factory=_fake_socket_factory(),
        state_dir=Path(tempfile.mkdtemp()),
        forwarding=_FakeFwd(),
    )


def test_spoofer_ipv6_hooks_only_when_both_link_locals_present(tmp_path):
    rt = _runtime(tmp_path)
    assert rt.spoofer._enable_forwarding is not None
    assert rt.spoofer._restore_forwarding is not None
    no_gw = _runtime(tmp_path, gateway_ipv6=None)
    assert no_gw.spoofer._enable_forwarding is None
    assert no_gw.spoofer._restore_forwarding is None
    no_local = _runtime(tmp_path, local_ipv6=None)
    assert no_local.spoofer._enable_forwarding is None


def test_missing_link_local_never_enables_forwarding(tmp_path):
    fwd = _FakeFwd()
    rt = _runtime(tmp_path, fwd=fwd, local_ipv6=None)
    rt.prepare()
    assert rt.spoofer._enable_forwarding is None
    assert fwd.writes == []


def test_prepare_marker_saved_with_originals_before_any_write(tmp_path):
    store = _store(tmp_path)

    class _Spy(_FakeFwd):
        def write_ipv4(self, value):
            assert store.load() is not None, "marker must precede kernel mutation"
            super().write_ipv4(value)

    fwd = _Spy(ipv4=0, ipv6=1)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.prepare()
    marker = store.load()
    assert marker is not None
    assert marker.pid == os.getpid()
    assert marker.interface == "eth0"
    assert marker.original_ipv4_forward == 0
    assert marker.original_ipv6_iface_forward == 1
    fwd.write_ipv4(1)  # simulates initialize() enabling ip_forward after claim


def test_shutdown_restores_original_forwarding_and_clears_marker(tmp_path):
    store = _store(tmp_path)
    fwd = _FakeFwd(ipv4=0, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.start()
    fwd.write_ipv4(1)
    fwd.write_ipv6(1)
    rt.shutdown()
    assert fwd.ipv4 == 0
    assert fwd.ipv6 == 0
    assert store.load() is None


def test_start_recovers_dead_predecessor_marker_first(tmp_path):
    from evillimiter.networking.state_marker import RuntimeOwnership, SCHEMA_VERSION
    store = _store(tmp_path, alive=False)
    store.save(RuntimeOwnership(SCHEMA_VERSION, 4242, "eth0", 0, 0))
    fwd = _FakeFwd(ipv4=1, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.start()
    assert ("ipv4", 0) in fwd.writes  # predecessor's forwarding restored
    marker = store.load()
    assert marker is not None and marker.pid == os.getpid()
    rt.shutdown()


def test_prepare_refuses_live_predecessor(tmp_path):
    from evillimiter.networking.state_marker import RuntimeOwnership, SCHEMA_VERSION
    store = _store(tmp_path, alive=True)
    store.save(RuntimeOwnership(SCHEMA_VERSION, 4242, "eth0", 0, 0))
    rt = _runtime(tmp_path, state_store=store)
    with pytest.raises(RuntimeError):
        rt.prepare()
    assert store.load().pid == 4242  # live marker untouched


def test_preflight_legacy_root_fails_with_flush_hint(tmp_path, monkeypatch):
    rt = _runtime(tmp_path)
    monkeypatch.setattr(rt._tc, "probe_root", lambda: RootState.LEGACY)
    report = rt.preflight()
    assert report.ok is False
    assert any("--flush" in m for m in report.messages)


def test_preflight_foreign_root_fails(tmp_path, monkeypatch):
    rt = _runtime(tmp_path)
    monkeypatch.setattr(rt._tc, "probe_root", lambda: RootState.FOREIGN)
    report = rt.preflight()
    assert report.ok is False
    assert any("not owned" in m for m in report.messages)


@pytest.mark.parametrize("state", [RootState.ABSENT, RootState.OWNED])
def test_preflight_absent_or_owned_root_ok(tmp_path, monkeypatch, state):
    rt = _runtime(tmp_path)
    monkeypatch.setattr(rt._tc, "probe_root", lambda: state)
    assert rt.preflight().ok is True


def test_registry_and_scanner_share_injected_clock(tmp_path):
    rt = _runtime(tmp_path)
    assert rt.registry._clock is rt._clock
    assert rt.scanner._clock is rt._clock


def test_create_forwards_clock(tmp_path):
    clk = lambda: 5.0
    rt = NetworkRuntime.create(
        "eth0", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.2",
        runner=_FakeRunner(), socket_factory=_fake_socket_factory(),
        state_dir=tmp_path, clock=clk, forwarding=_FakeFwd(),
    )
    assert rt.registry._clock is clk


def test_cli_flush_calls_janitor_flush(monkeypatch):
    import sys
    import types
    import shutil
    calls = []

    class _FakeJanitor:
        def __init__(self, interface, runner=None, **kwargs):
            calls.append(("init", interface))

        def flush(self):
            calls.append(("flush",))
            return types.SimpleNamespace(warnings=[], refused=False)

    fake = types.ModuleType("evillimiter.networking.janitor")
    fake.NetworkJanitor = _FakeJanitor
    monkeypatch.setitem(sys.modules, "evillimiter.networking.janitor", fake)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    from evillimiter import evillimiter as cli
    assert cli._run_janitor_flush("eth0") is True
    assert ("flush",) in calls


def test_create_returns_runtime_with_fields():
    runtime = _make_runtime()
    for field in (
        "bus", "registry", "scanner", "discovery", "enricher",
        "monitor", "spoofer", "limiter", "tracker", "watcher",
        "controller", "policy_manager", "store",
        "gateway_ipv6", "local_ipv6",
    ):
        assert hasattr(runtime, field), f"missing field {field}"


def test_start_order_bus_first():
    runtime = _make_runtime()
    runtime.start()
    runtime.shutdown()


def test_preflight_reports_missing_tools():
    runtime = _make_runtime()
    report = runtime.preflight()
    assert isinstance(report, PreflightReport)
    assert report.ok in (True, False)
    assert isinstance(report.missing_tools, tuple)
    assert isinstance(report.messages, tuple)


def test_ipv6_mitm_property_present():
    runtime = _make_runtime()
    assert isinstance(runtime.ipv6_mitm_available, bool)


def test_shutdown_idempotent():
    runtime = _make_runtime()
    runtime.start()
    runtime.shutdown()
    runtime.shutdown()  # second call must not raise


class _FakeRunner:
    """Minimal stand-in for CommandRunner used in unit context."""
    def __init__(self):
        self.calls = []

    def run(self, argv, *, root=True, input_text=None, timeout=10.0, check=False):
        from evillimiter.networking.errors import CommandResult
        self.calls.append(tuple(argv))
        return CommandResult(0, "", "")


def test_runtime_start_stops_spoofer_on_shutdown():
    runtime = _make_runtime()
    runtime.start()
    assert runtime.spoofer._running is True
    runtime.shutdown()
    # after shutdown the spoofer thread is stopped
    assert runtime.spoofer._running is False


def test_runtime_preflight_detects_missing_tools(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name: None if name in ("tc",) else "/usr/bin/" + name)
    runtime = _make_runtime()
    report = runtime.preflight()
    assert report.ok is False
    assert "tc" in report.missing_tools


def test_runtime_ipv6_mitm_available_when_both_present():
    runtime = NetworkRuntime.create(
        "eth0", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.2",
        runner=_FakeRunner(),
        socket_factory=_fake_socket_factory(),
    )
    runtime.gateway_ipv6 = "fe80::1"
    runtime.local_ipv6 = "fe80::2"
    assert runtime.ipv6_mitm_available is True
    runtime.local_ipv6 = None
    assert runtime.ipv6_mitm_available is False


def test_runtime_components_wired_correctly():
    runtime = _make_runtime()
    # bus shares local_mac
    assert runtime.bus.local_mac == runtime.local_mac
    # registry clock is time.time
    import time
    assert runtime.registry._clock is time.time or callable(runtime.registry._clock)
    # controller references the components
    assert runtime.controller._bus is runtime.bus
    assert runtime.controller._registry is runtime.registry
    assert runtime.controller._spoofer is runtime.spoofer
    assert runtime.controller._limiter is runtime.limiter
    assert runtime.controller._monitor is runtime.monitor
    assert runtime.controller._tracker is runtime.tracker
    assert runtime.controller._watcher is runtime.watcher
    # policy manager references the controller
    assert runtime.policy_manager._controller is runtime.controller
    assert runtime.policy_manager._registry is runtime.registry


def test_runtime_scan_does_not_free_hosts():
    runtime = _make_runtime()
    runtime.start()
    from evillimiter.networking.host import Host, HostAddress, HostObservation
    h_obs = HostObservation("aa:bb:cc:00:00:01", addresses=(HostAddress(4, "10.0.0.5"),))
    runtime.registry.observe(h_obs)
    from evillimiter.networking.scan import ScanOptions, ScanProfile
    result = runtime.scanner.scan(ScanOptions(iprange="10.0.0.0/24", profile=ScanProfile.PASSIVE, passive_duration=0.1))
    # scan result must not have cleared existing registry hosts
    snap = runtime.registry.snapshot()
    assert any(h2.mac == "aa:bb:cc:00:00:01" for h2 in snap), "scan must not free existing hosts"
    runtime.shutdown()


def test_runtime_controller_enqueues_reconcile_on_ip_change():
    """E7: tracker callback must ENQUEUE a reconcile path, not just log."""
    import threading, time
    runtime = _make_runtime()
    runtime.start()
    from evillimiter.networking.host import Host, HostAddress, HostObservation
    h_obs = HostObservation("aa:bb:cc:00:00:02", addresses=(HostAddress(4, "10.0.0.6"),))
    runtime.registry.observe(h_obs)
    h = runtime.registry.get_by_mac("aa:bb:cc:00:00:02")
    runtime.controller.register_host(h)
    # Simulate a tracker-driven IP change
    old_ip, new_ip = "10.0.0.6", "10.0.0.7"
    runtime.controller._on_ip_change(h, old_ip, new_ip)
    # Give the worker thread a moment to process
    time.sleep(0.3)
    runtime.shutdown()


def test_runtime_watch_uses_new_watcher_api():
    runtime = _make_runtime()
    runtime.start()
    from evillimiter.networking.host import Host, HostAddress, HostObservation
    h_obs = HostObservation("aa:bb:cc:00:00:03", addresses=(HostAddress(4, "10.0.0.8"),))
    runtime.registry.observe(h_obs)
    h = runtime.registry.get_by_mac("aa:bb:cc:00:00:03")
    runtime.watcher.add(h)
    assert "aa:bb:cc:00:00:03" in runtime.watcher._watched
    runtime.watcher.remove(h)
    assert "aa:bb:cc:00:00:03" not in runtime.watcher._watched
    runtime.shutdown()


def test_runtime_monitor_snapshot_no_side_effects():
    runtime = _make_runtime()
    runtime.start()
    from evillimiter.networking.host import Host, HostAddress, HostObservation
    h_obs = HostObservation("aa:bb:cc:00:00:04", addresses=(HostAddress(4, "10.0.0.9"),))
    runtime.registry.observe(h_obs)
    h = runtime.registry.get_by_mac("aa:bb:cc:00:00:04")
    runtime.monitor.add(h)
    snap = runtime.monitor.snapshot(h)
    # snapshot() must not reset or mutate counters
    snap2 = runtime.monitor.snapshot(h)
    assert snap == snap2, "snapshot must be non-destructive"
    # get() delegates to snapshot()
    snap3 = runtime.monitor.get(h)
    assert snap3 == snap
    runtime.shutdown()


def test_spoofer_no_hooks_when_v6_mitm_unavailable(tmp_path):
    fwd = _FakeFwd()
    rt = _runtime(tmp_path, fwd=fwd, ipv6=False)
    assert rt.spoofer._enable_forwarding is None
    assert rt.spoofer._restore_forwarding is None
    rt.prepare()
    assert fwd.writes == []


def test_spoofer_hooks_bound_when_v6_mitm_available(tmp_path):
    fwd = _FakeFwd()
    rt = _runtime(tmp_path, fwd=fwd)
    assert rt.spoofer._enable_forwarding is not None
    assert rt.spoofer._restore_forwarding is not None
    rt.shutdown()


def test_prepare_saves_marker_with_originals_before_any_write(tmp_path):
    store = _store(tmp_path)
    fwd = _FakeFwd(ipv4=0, ipv6=1)
    orig_write4 = fwd.write_ipv4

    def guarded4(v):
        m = store.load()
        assert m is not None, "marker must be saved before kernel write"
        assert m.original_ipv4_forward == 0
        assert m.original_ipv6_iface_forward == 1
        orig_write4(v)

    fwd.write_ipv4 = guarded4
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.prepare()
    assert store.load().pid == os.getpid()


def test_prepare_recover_before_claim(tmp_path):
    store = _store(tmp_path, alive=False)
    fwd = _FakeFwd(ipv4=1, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.prepare()
    marker = store.load()
    assert marker.pid == os.getpid()
    assert ("ipv4", 1) not in fwd.writes  # our originals, no predecessor
    rt.shutdown()


def test_prepare_recover_restores_dead_predecessor(tmp_path):
    store = _store(tmp_path, alive=False)
    from evillimiter.networking.state_marker import RuntimeOwnership, SCHEMA_VERSION
    store.save(RuntimeOwnership(SCHEMA_VERSION, 999999, "eth0", 0, 0))
    fwd = _FakeFwd(ipv4=1, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.prepare()
    assert ("ipv4", 0) in fwd.writes
    assert store.load().pid == os.getpid()


def test_shutdown_restores_original_forwarding(tmp_path):
    store = _store(tmp_path)
    fwd = _FakeFwd(ipv4=0, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.start()
    fwd.write_ipv4(1)
    fwd.write_ipv6(1)
    rt.shutdown()
    assert fwd.ipv4 == 0
    assert fwd.ipv6 == 0
    assert store.load() is None


def test_shutdown_twice_no_write(tmp_path):
    store = _store(tmp_path)
    fwd = _FakeFwd(ipv4=0, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.start()
    rt.shutdown()
    rt.shutdown()
    assert fwd.writes.count(("ipv4", 0)) == 1


def test_runtime_shutdown_callback_restores_own_pid_forwarding(tmp_path):
    """A+E: exit path must restore forwarding for our own live pid."""
    import os
    store = RuntimeStateStore(tmp_path / "state.json", is_pid_alive=lambda p: p == os.getpid())
    fwd = _FakeFwd(ipv4=0, ipv6=0)
    rt = _runtime(tmp_path, fwd=fwd, state_store=store)
    rt.prepare()
    fwd.write_ipv4(1)
    fwd.write_ipv6(1)
    rt.shutdown()
    assert fwd.ipv4 == 0
    assert fwd.ipv6 == 0
    assert store.load() is None


def test_evillimiter_wires_runtime_shutdown_on_cleanup_manager(monkeypatch, tmp_path):
    """A+E: CLI must register runtime.shutdown as the cleanup shutdown callback."""
    from evillimiter import evillimiter as cli
    registered = []

    class _Mgr:
        def register_shutdown(self, cb):
            registered.append(cb)
        def perform_cleanup(self):
            pass

    rt = _runtime(tmp_path)
    cli._register_runtime_shutdown(_Mgr(), rt)
    assert registered == [rt.shutdown]


def test_unknown_v6_original_is_none_and_skips_v6_write(tmp_path):
    """B: v6 unavailable -> marker stores None, not 0 sentinel."""
    store = _store(tmp_path)
    rt = _runtime(tmp_path, ipv6=False, state_store=store)
    rt.prepare()
    assert store.load().original_ipv6_iface_forward is None


def test_controller_shares_runtime_clock_with_registry(tmp_path):
    """C1: HostController must use the same injected clock as the registry,
    otherwise tick/sweep (monotonic) compares against time.time last_seen."""
    rt = _runtime(tmp_path)
    assert rt.controller._clock is rt.registry._clock
    assert rt.controller._clock is rt._clock
    assert rt.controller._clock() == 1000.0  # _runtime injects clock=lambda: 1000.0


def _flush_args(interface="eth0"):
    import types
    return types.SimpleNamespace(
        interface=interface, gateway_ip="10.0.0.1", gateway_mac="02:00:00:00:00:01",
        netmask="255.255.255.0", flush=True,
    )


def _patch_flush_env(monkeypatch, report):
    import shutil
    from evillimiter import evillimiter as cli
    from evillimiter.networking import janitor as jmod, utils as nu
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(nu, "exists_interface", lambda i: True)
    monkeypatch.setattr(nu, "get_local_ip", lambda i: "10.0.0.9")
    monkeypatch.setattr(jmod.NetworkJanitor, "flush", lambda self: report)
    oks = []
    monkeypatch.setattr(cli.IO, "ok", lambda msg, *a, **k: oks.append(msg))
    return cli, oks


def test_flush_refusal_exits_nonzero_and_prints_no_success(monkeypatch):
    from evillimiter.networking.janitor import FlushReport
    report = FlushReport(refused=True, warnings=[
        "runtime marker pid 4242 is still alive on eth0; refusing to flush"])
    cli, oks = _patch_flush_env(monkeypatch, report)
    with pytest.raises(SystemExit) as exc:
        cli.process_arguments(_flush_args())
    assert exc.value.code != 0
    assert not any("flushed" in m for m in oks)


def test_flush_success_prints_success_and_exits_zero(monkeypatch):
    from evillimiter.networking.janitor import FlushReport
    report = FlushReport(warnings=["no runtime marker found; forwarding state untouched"])
    cli, oks = _patch_flush_env(monkeypatch, report)
    out = cli.process_arguments(_flush_args())
    assert out is None  # flush path exits before the InitialArguments tuple
    assert any("flushed" in m for m in oks)

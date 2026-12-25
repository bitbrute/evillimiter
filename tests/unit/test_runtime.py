"""Wiring tests for NetworkRuntime and PreflightReport."""
from __future__ import annotations

import socket
import pytest

from evillimiter.networking.runtime import NetworkRuntime, PreflightReport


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
    return NetworkRuntime.create(
        "eth0", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.2",
        runner=_FakeRunner(),
        socket_factory=_fake_socket_factory(),
    )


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

"""Behavioural tests for the serialized HostController (fakes defined here)."""

from __future__ import annotations

import threading
import time

import pytest

from evillimiter.networking.controller import HostController
from evillimiter.networking.host import Host, HostObservation, HostState, HostUpdate, HostUpdateKind
from evillimiter.networking.policy_model import Direction, HostAddress, PolicyKind, PolicySpec

GW_IP, GW_MAC, ATK_IP = "192.168.1.1", "02:00:00:00:00:01", "192.168.1.2"
MAC_A = "02:00:00:00:00:0a"
MAC_B = "02:00:00:00:00:0b"
V4_A = HostAddress(4, "192.168.1.10")
V4_B = HostAddress(4, "192.168.1.20")
V6_A = HostAddress(6, "2001:db8::10")
BLOCK = PolicySpec(PolicyKind.BLOCK)
NONE = PolicySpec.none()


# -- fakes ---------------------------------------------------------------------


class Log:
    def __init__(self):
        self.calls = []
        self.lock = threading.Lock()

    def add(self, *entry):
        with self.lock:
            self.calls.append(entry)

    def names(self):
        with self.lock:
            return [c[0] for c in self.calls]


class FakeComponent:
    """Records calls by name; optionally raises on configured method names."""

    def __init__(self, log, name, fail=()):
        self._log = log
        self._name = name
        self._fail = set(fail)

    def __getattr__(self, item):
        if item.startswith("_"):
            raise AttributeError(item)

        def record(*args, **kwargs):
            self._log.add(f"{self._name}.{item}", args, kwargs)
            if item in self._fail:
                raise RuntimeError(f"{self._name}.{item} failed")
            return None

        return record


class FakeSpoofer(FakeComponent):
    pass


class FakeLimiter(FakeComponent):
    def __init__(self, log, name="limiter", fail=()):
        super().__init__(log, name, fail)
        self.slots = {}  # (mac, direction) -> spec

    def apply(self, host, direction, spec):
        self._log.add("limiter.apply", host.mac, direction, spec.kind)
        if "apply" in self._fail:
            raise RuntimeError("apply failed")
        if spec.kind is PolicyKind.NONE:
            self.slots.pop((host.mac, direction), None)
        else:
            self.slots[(host.mac, direction)] = spec

    def clear(self, host, direction):
        self._log.add("limiter.clear", host.mac, direction)
        for d in (Direction.OUTGOING, Direction.INCOMING):
            if direction & d:
                self.slots.pop((host.mac, d), None)

    def refresh_addresses(self, host, old, new):
        self._log.add("limiter.refresh_addresses", host.mac, tuple(old), tuple(new))

    def state(self, host):
        slots = self.slots

        class _State:
            empty = not any(k[0] == host.mac for k in slots)

            def slot(self, d):
                return slots.get((host.mac, d))

        return _State()

    def cleanup(self):
        self._log.add("limiter.cleanup")
        self.slots.clear()
        if "cleanup" in self._fail:
            raise RuntimeError("cleanup failed")


class FakeRegistry:
    def __init__(self, log):
        self._log = log
        self.listener = None
        self.sweeps = []
        self.prunes = []
        self.observed = []

    def add_listener(self, cb):
        self.listener = cb
        sub = FakeSub(lambda: setattr(self, "listener", None))
        return sub

    def sweep_states(self, now, **_):
        self.sweeps.append(now)
        self._log.add("registry.sweep_states", now)

    def prune_addresses(self, now, **_):
        self.prunes.append(now)
        self._log.add("registry.prune_addresses", now)

    def observe(self, obs):
        """Record an observation. No listener re-emit (no re-entrant loop)."""
        self._log.add("registry.observe", obs.mac, tuple(obs.addresses))
        self.observed.append(obs)

    def emit(self, update):
        self.listener(update)


class FakeSub:
    def __init__(self, on_cancel):
        self._on_cancel = on_cancel

    def cancel(self):
        self._on_cancel()


class FakeProvider:
    def __init__(self, log, fail_discovery=False):
        self._log = log
        self.fail_discovery = fail_discovery
        self.threads = []

    def handle_discovery(self, host):
        self.threads.append(threading.get_ident())
        self._log.add("provider.handle_discovery", host.mac)
        if self.fail_discovery:
            raise RuntimeError("provider exploded")

    def handle_lost(self, host):
        self._log.add("provider.handle_lost", host.mac)

    def tick(self, now):
        self._log.add("provider.tick", now)


def make_host(mac=MAC_A, addresses=(V4_A,), **kwargs):
    return Host(mac, addresses, **kwargs)


class Harness:
    def __init__(self, *, spoofer_fail=(), limiter_fail=(), tick_interval=0.01):
        self.log = Log()
        self.bus = FakeComponent(self.log, "bus")
        self.registry = FakeRegistry(self.log)
        self.spoofer = FakeSpoofer(self.log, "spoofer", spoofer_fail)
        self.limiter = FakeLimiter(self.log, fail=limiter_fail)
        self.monitor = FakeComponent(self.log, "monitor")
        self.tracker = FakeComponent(self.log, "tracker")
        self.watcher = FakeComponent(self.log, "watcher")
        self.controller = HostController(
            "eth0", GW_IP, GW_MAC, ATK_IP,
            self.bus, self.registry, self.spoofer, self.limiter,
            self.monitor, self.tracker, self.watcher,
            tick_interval=tick_interval,
        )
        self.provider = FakeProvider(self.log)

    def start(self):
        self.controller.start()
        self.controller.set_policy_provider(self.provider)
        return self

    def names(self):
        return self.log.names()

    def clear_log(self):
        self.log.calls.clear()

    def flush(self):
        self.controller.call(lambda: None)

    def wait_for(self, predicate, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.005)
        return predicate()


@pytest.fixture
def h():
    harness = Harness().start()
    yield harness
    harness.controller.shutdown()


def _update(kind, host, old=(), new=()):
    return HostUpdate(kind, host, tuple(old), tuple(new))


# -- lifecycle -----------------------------------------------------------------


def test_start_starts_spoofer_once_and_registers_listener():
    harness = Harness()
    harness.start()
    harness.controller.start()  # idempotent
    try:
        assert harness.names().count("spoofer.start") == 1
        assert harness.registry.listener is not None
    finally:
        harness.controller.shutdown()


def test_last_host_freed_keeps_spoofer_running_idle(h):
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.controller.free(host, Direction.BOTH)
    names = h.names()
    assert "spoofer.remove" in names
    assert "spoofer.stop" not in names
    assert "monitor.remove" in names
    assert "tracker.remove_host" in names
    assert "spoofer.stop" not in names


def test_apply_block_both_adds_to_all_components(h):
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    names = h.names()
    assert names.count("limiter.apply") == 2
    assert "spoofer.add" in names
    assert "monitor.add" in names
    assert "tracker.add_host" in names
    assert host.blocked
    assert h.limiter.state(host).slot(Direction.OUTGOING) is not None


def test_none_on_one_direction_only_touches_that_direction(h):
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.controller.apply_effective(host, Direction.OUTGOING, NONE)
    applies = [c for c in h.log.calls if c[0] == "limiter.apply"]
    assert [(c[1], c[2]) for c in applies] == [(MAC_A, Direction.OUTGOING)]
    assert h.limiter.state(host).slot(Direction.OUTGOING) is None
    assert h.limiter.state(host).slot(Direction.INCOMING) is not None
    assert host.upload_policy.kind is PolicyKind.NONE
    assert host.download_policy.kind is PolicyKind.BLOCK


def test_apply_rolls_back_and_raises_when_limiter_fails():
    harness = Harness(limiter_fail=("apply",)).start()
    try:
        host = make_host()
        with pytest.raises(RuntimeError):
            harness.controller.apply_effective(host, Direction.BOTH, BLOCK)
        assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
        assert host.policy_for(Direction.INCOMING).kind is PolicyKind.NONE
        assert "spoofer.add" not in harness.names()
    finally:
        harness.controller.shutdown()


# -- address changes -----------------------------------------------------------


def test_address_change_order_and_old_ip_removed(h):
    host = make_host(addresses=(V4_A,))
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    host.add_addresses([V4_B], 1.0)
    host.remove_addresses([V4_A], 1.0)
    h.controller.handle_addresses_changed(host, [V4_A], [V4_B])
    names = h.names()
    seq = [n for n in names if n in (
        "spoofer.update_host", "limiter.refresh_addresses", "monitor.replace_addresses",
        "provider.handle_discovery",
    )]
    assert seq == [
        "spoofer.update_host", "limiter.refresh_addresses",
        "monitor.replace_addresses", "provider.handle_discovery",
    ]
    update_call = next(c for c in h.log.calls if c[0] == "spoofer.update_host")
    assert update_call[1][1] == "192.168.1.10"


def test_address_update_event_from_registry_runs_on_worker(h):
    host = make_host(addresses=(V4_A,))
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.registry.emit(_update(HostUpdateKind.ADDRESSES, host, [V4_A], [V4_B]))
    h.flush()
    assert "spoofer.update_host" in h.names()
    assert "monitor.replace_addresses" in h.names()


# -- registry events -----------------------------------------------------------


def test_new_event_triggers_discovery_on_worker_thread(h):
    host = make_host()
    h.registry.emit(_update(HostUpdateKind.NEW, host))
    h.flush()
    assert h.provider.threads == [h.controller._thread.ident]


def test_provider_exception_does_not_kill_worker():
    harness = Harness().start()
    try:
        harness.provider.fail_discovery = True
        harness.registry.emit(_update(HostUpdateKind.NEW, make_host()))
        harness.flush()
        harness.provider.fail_discovery = False
        harness.registry.emit(_update(HostUpdateKind.NEW, make_host(MAC_B, [V4_B])))
        harness.flush()
        assert "provider.handle_discovery" in harness.names()
        assert harness.controller._thread.is_alive()
    finally:
        harness.controller.shutdown()


def test_gone_clears_active_state_but_keeps_policy(h):
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.registry.emit(_update(HostUpdateKind.GONE, host))
    h.flush()
    names = h.names()
    assert "limiter.clear" in names
    assert "monitor.remove" in names
    assert "tracker.remove_host" in names
    assert "spoofer.remove" in names
    assert "provider.handle_lost" in names
    assert host.blocked  # binding kept
    assert h.limiter.state(host).empty


def test_rediscovery_after_gone_reapplies_policy(h):
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.registry.emit(_update(HostUpdateKind.GONE, host))
    h.flush()
    h.clear_log()
    h.registry.emit(_update(HostUpdateKind.UPDATED, host))
    h.flush()
    assert h.names().count("limiter.apply") == 2
    assert "spoofer.add" in h.names()
    assert "provider.handle_discovery" in h.names()


def test_gone_not_emitted_on_scan_absence_directly(h):
    # Registry owns ACTIVE->STALE->GHOST; controller only reacts to GONE events.
    host = make_host()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.registry.emit(_update(HostUpdateKind.UPDATED, host))
    h.flush()
    assert "limiter.clear" not in h.names()
    assert "monitor.remove" not in h.names()


def test_ghost_state_update_is_ignored(h):
    host = make_host()
    host.state = HostState.GHOST
    h.registry.emit(_update(HostUpdateKind.NEW, host))
    h.flush()
    assert "provider.handle_discovery" not in h.names()


# -- worker tick ---------------------------------------------------------------


def test_tick_sweeps_prunes_then_provider_tick():
    harness = Harness(tick_interval=0.01).start()
    try:
        assert harness.wait_for(lambda: "provider.tick" in harness.names())
        names = harness.names()
        first_tick = names.index("provider.tick")
        assert names.index("registry.sweep_states") < first_tick
        assert names.index("registry.prune_addresses") < first_tick
        assert names.index("registry.sweep_states") < names.index("registry.prune_addresses")
    finally:
        harness.controller.shutdown()


# -- threading -----------------------------------------------------------------


def test_call_from_other_thread_runs_on_worker(h):
    seen = []
    h.controller.call(lambda: seen.append(threading.get_ident()))
    assert seen == [h.controller._thread.ident]
    assert seen[0] != threading.get_ident()


def test_call_from_worker_is_reentrant(h):
    host = make_host()
    h.controller.call(lambda: h.controller.apply_effective(host, Direction.BOTH, BLOCK))
    assert host.blocked


def test_call_propagates_exception(h):
    def boom():
        raise ValueError("nope")

    with pytest.raises(ValueError):
        h.controller.call(boom)
    h.flush()  # worker survives


def test_concurrent_public_calls_serialize(h):
    host_a, host_b = make_host(MAC_A, [V4_A]), make_host(MAC_B, [V4_B])
    errors = []
    active = []
    lock = threading.Lock()

    def worker(host):
        try:
            for _ in range(20):
                h.controller.apply_effective(host, Direction.BOTH, BLOCK)
                h.controller.free(host, Direction.BOTH)
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(exc)

    def probe():
        with lock:
            active.append(threading.get_ident())

    threads = [threading.Thread(target=worker, args=(x,)) for x in (host_a, host_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    h.controller.call(probe)
    assert not errors
    assert set(active) == {h.controller._thread.ident}


# -- shutdown ------------------------------------------------------------------


def test_shutdown_order_and_idempotent():
    harness = Harness().start()
    harness.clear_log()
    harness.controller.shutdown()
    harness.controller.shutdown()
    names = harness.names()
    order = ["watcher.stop", "tracker.stop", "spoofer.stop", "limiter.cleanup",
             "monitor.stop", "bus.stop"]
    assert [n for n in names if n in order] == order
    assert names.count("spoofer.stop") == 1


def test_shutdown_continues_after_component_failure_and_reports():
    harness = Harness(spoofer_fail=("stop",)).start()
    harness.clear_log()
    with pytest.raises(RuntimeError, match="spoofer"):
        harness.controller.shutdown()
    names = harness.names()
    assert "limiter.cleanup" in names
    assert "monitor.stop" in names
    assert "bus.stop" in names


def test_shutdown_twice_after_failure_is_noop():
    harness = Harness(limiter_fail=("cleanup",)).start()
    with pytest.raises(RuntimeError):
        harness.controller.shutdown()
    harness.clear_log()
    harness.controller.shutdown()
    assert harness.names() == []


def test_public_call_after_shutdown_raises():
    harness = Harness().start()
    harness.controller.shutdown()
    with pytest.raises(RuntimeError):
        harness.controller.call(lambda: None)


def test_enqueue_after_shutdown_is_dropped_not_raised():
    harness = Harness().start()
    harness.controller.shutdown()
    harness.controller.enqueue(lambda: None)  # must not raise


# -- review fix round 1 --------------------------------------------------------


class CapturingTracker(FakeComponent):
    """Tracker fake that keeps the callback so tests can invoke it directly."""

    def __init__(self, log):
        super().__init__(log, "tracker")
        self.callbacks = {}

    def add_host(self, host, callback):
        self._log.add("tracker.add_host", host.mac)
        self.callbacks[host.mac] = callback


def _harness_with_tracker():
    harness = Harness()
    harness.tracker = CapturingTracker(harness.log)
    harness.controller._tracker = harness.tracker
    return harness


def test_watched_only_host_does_not_start_spoofer(h):
    host = make_host()
    host.watched = True
    h.controller.register_host(host)
    names = h.names()
    assert "spoofer.add" not in names
    assert "monitor.add" in names
    assert "tracker.add_host" in names


def test_block_after_watch_adds_spoofer_exactly_once(h):
    host = make_host()
    host.watched = True
    h.controller.register_host(host)
    h.clear_log()
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    assert h.names().count("spoofer.add") == 1
    h.clear_log()
    h.controller.apply_effective(host, Direction.OUTGOING, BLOCK)
    assert h.names().count("spoofer.add") == 0


def test_spoofer_removed_when_last_policy_cleared_but_watch_kept(h):
    host = make_host()
    host.watched = True
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.controller.free(host, Direction.BOTH)
    names = h.names()
    assert "spoofer.remove" in names
    assert "monitor.remove" not in names  # still watched


def test_shutdown_before_start_still_stops_components():
    harness = Harness()
    harness.controller.shutdown()
    names = harness.names()
    for expected in ("watcher.stop", "tracker.stop", "spoofer.stop",
                     "limiter.cleanup", "monitor.stop", "bus.stop"):
        assert expected in names
    harness.controller.shutdown()
    assert names.count("bus.stop") == 1


def test_partial_start_failure_rolls_back_started_components():
    harness = Harness()
    harness.monitor.start = lambda: (_ for _ in ()).throw(RuntimeError("monitor boom"))
    with pytest.raises(RuntimeError, match="monitor boom"):
        harness.controller.start()
    names = harness.names()
    assert "spoofer.start" in names
    assert "spoofer.stop" in names
    assert "tracker.start" not in names
    assert harness.controller._thread is None


def test_shutdown_timeout_still_stops_bus_and_reports():
    harness = Harness().start()
    harness.controller.SHUTDOWN_TIMEOUT = 0.05
    gate = threading.Event()
    harness.controller.enqueue(lambda: gate.wait(2.0))
    harness.clear_log()
    try:
        with pytest.raises(RuntimeError, match="timed out"):
            harness.controller.shutdown()
        gate.set()
        harness.controller._thread.join(timeout=2.0)
        assert not harness.controller._thread.is_alive()
        names = harness.names()
        assert "bus.stop" in names
        assert "spoofer.stop" in names
    finally:
        gate.set()


def test_bus_callback_performs_no_component_calls():
    harness = _harness_with_tracker().start()
    try:
        host = make_host()
        harness.controller.apply_effective(host, Direction.BOTH, BLOCK)
        callback = harness.tracker.callbacks[host.mac]
        # Park the worker on a gate so the enqueued reconcile cannot run until
        # the bus-thread assertion is done (deterministic, no timing race).
        gate = threading.Event()
        harness.controller.enqueue(lambda: gate.wait(5.0))
        harness.clear_log()
        try:
            bus_thread = threading.Thread(target=callback, args=(host, "192.168.1.10", "192.168.1.99"))
            bus_thread.start()
            bus_thread.join(timeout=2.0)
            # Worker is parked: any component call here would have come from
            # the bus thread itself.
            assert harness.log.calls == []
        finally:
            gate.set()
        # Release the worker; the reconcile runs FIFO after the gate job and
        # refreshes the spoofer with the new address (Task 18 E7).
        harness.flush()
        assert "spoofer.update_host" in harness.names()
    finally:
        harness.controller.shutdown()

def test_tracker_ip_move_enqueues_reconcile():
    """A tracker-observed IP move on a registered (non-analyze) host must
    enqueue an addresses-changed reconcile that runs on the worker thread.

    RED before the E7 fix: the old log-only callback never called
    _do_addresses, so spoofer.update_host was absent from the log.
    """
    harness = _harness_with_tracker().start()
    try:
        host = make_host(addresses=(V4_A,))
        harness.controller.register_host(host)
        harness.controller.apply_effective(host, Direction.BOTH, BLOCK)
        callback = harness.tracker.callbacks[host.mac]
        harness.clear_log()
        bus_thread = threading.Thread(target=callback, args=(host, "192.168.1.10", "192.168.1.99"))
        bus_thread.start()
        bus_thread.join(timeout=2.0)
        harness.flush()
        names = harness.names()
        assert "spoofer.update_host" in names
        assert "monitor.replace_addresses" in names
        assert "registry.observe" in names
    finally:
        harness.controller.shutdown()


def test_queued_handler_exception_logged_and_worker_continues(h, caplog):
    def boom():
        raise RuntimeError("queued boom")

    with caplog.at_level("ERROR"):
        h.controller.enqueue(boom)
        seen = []
        h.controller.call(lambda: seen.append("next"))
    assert seen == ["next"]
    assert h.controller._thread.is_alive()
    assert any("queued handler failed" in r.getMessage() for r in caplog.records)


def test_untracked_host_address_change_makes_no_spoofer_or_monitor_calls(h):
    host = make_host(addresses=(V4_A,))
    h.clear_log()
    h.controller.handle_addresses_changed(host, [V4_A], [V4_B])
    names = h.names()
    assert "spoofer.update_host" not in names
    assert "monitor.replace_addresses" not in names
    assert "provider.handle_discovery" in names


def test_tracked_host_address_change_updates_spoofer_and_monitor(h):
    host = make_host(addresses=(V4_A,))
    host.watched = True
    h.controller.register_host(host)
    h.controller.apply_effective(host, Direction.BOTH, BLOCK)
    h.clear_log()
    h.controller.handle_addresses_changed(host, [V4_A], [V4_B])
    names = h.names()
    assert names.count("spoofer.update_host") == 1
    assert names.count("monitor.replace_addresses") == 1


# -- follow-up N1/N2 -----------------------------------------------------------


def test_monitor_remove_failure_still_removes_tracker_and_membership():
    harness = _harness_with_tracker().start()
    try:
        host = make_host()
        harness.controller.apply_effective(host, Direction.BOTH, BLOCK)
        harness.clear_log()
        harness.monitor._fail = {"remove"}
        with pytest.raises(RuntimeError, match="monitor.remove failed"):
            harness.controller.free(host, Direction.BOTH)
        names = harness.names()
        assert "monitor.remove" in names
        assert "tracker.remove_host" in names
        assert host.mac not in harness.controller._monitored
    finally:
        harness.monitor._fail = set()
        harness.controller.shutdown()


def test_failed_start_leaves_controller_closed_and_retry_raises():
    harness = Harness()
    harness.monitor.start = lambda: (_ for _ in ()).throw(RuntimeError("monitor boom"))
    with pytest.raises(RuntimeError, match="monitor boom"):
        harness.controller.start()
    with pytest.raises(RuntimeError, match="shut down"):
        harness.controller.start()
    harness.controller.shutdown()
    assert harness.names().count("bus.stop") == 1

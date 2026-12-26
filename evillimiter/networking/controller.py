"""Serialized host controller.

One worker thread owns every host, policy, kernel, spoofer, monitor and tracker
mutation. Public methods submit work and wait; registry events are enqueued.
Bus-facing callbacks never touch the kernel.

Membership rules:
- spoofer: only while a host has a non-NONE policy (MITM required).
- monitor/tracker: while a host has a policy or is watched.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Any, Callable, Optional, Protocol, TypeVar

from evillimiter.networking.host import Host, HostObservation, HostState, HostUpdate, HostUpdateKind
from evillimiter.networking.policy_model import Direction, HostAddress, PolicyKind, PolicySpec

logger = logging.getLogger(__name__)

T = TypeVar("T")

_SINGLE = (Direction.OUTGOING, Direction.INCOMING)
_STOP = object()


class PolicyProvider(Protocol):
    def handle_discovery(self, host: Host) -> None: ...

    def handle_lost(self, host: Host) -> None: ...

    def tick(self, now: float) -> None: ...


class _Job:
    __slots__ = ("fn", "waiter", "done", "result", "error")

    def __init__(self, fn: Callable[[], Any], waiter: bool) -> None:
        self.fn = fn
        self.waiter = waiter
        self.done = threading.Event()
        self.result: Any = None
        self.error: Optional[BaseException] = None


def _resolve(direction: Any) -> tuple[Direction, ...]:
    resolved = Direction(direction)
    return tuple(d for d in _SINGLE if resolved & d)


def _has_policy(host: Host) -> bool:
    return any(host.policy_for(d).kind is not PolicyKind.NONE for d in _SINGLE)


class HostController:
    SHUTDOWN_TIMEOUT = 60.0

    def __init__(
        self,
        interface: str,
        gateway_ip: str,
        gateway_mac: str,
        attacker_ip: str,
        bus,
        registry,
        spoofer,
        limiter,
        monitor,
        tracker,
        watcher,
        *,
        clock: Callable[[], float] = time.monotonic,
        tick_interval: float = 0.5,
    ) -> None:
        if tick_interval <= 0:
            raise ValueError("tick_interval must be positive")
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower()
        self.attacker_ip = attacker_ip
        self._bus = bus
        self._registry = registry
        self._spoofer = spoofer
        self._limiter = limiter
        self._monitor = monitor
        self._tracker = tracker
        self._watcher = watcher
        self._clock = clock
        self._tick_interval = float(tick_interval)

        self._queue: "queue.Queue[Any]" = queue.Queue()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._started = False
        self._closed = False
        self._shut_down = False
        self._provider: Optional[PolicyProvider] = None
        self._listener = None
        # macs currently held by the spoofer (policy-only membership)
        self._spoofed: set[str] = set()
        # macs currently held by monitor + tracker (policy or watched)
        self._monitored: dict[str, Host] = {}

    # -- lifecycle -------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("controller is shut down")
            if self._started:
                return
            self._started = True
        started: list[Any] = []
        try:
            for comp in (self._spoofer, self._monitor, self._tracker, self._watcher):
                comp.start()
                started.append(comp)
        except BaseException:
            for comp in reversed(started):
                self._guard(f"rollback stop {type(comp).__name__}", comp.stop)
            # Failed start is terminal: a later start() raises, shutdown() still
            # runs the bus/limiter cleanup once.
            with self._lock:
                self._closed = True
            raise
        self._thread = threading.Thread(
            target=self._run, name="HostController-Worker", daemon=True
        )
        self._thread.start()
        self._listener = self._registry.add_listener(self._on_registry_update)

    def shutdown(self) -> None:
        with self._lock:
            if self._shut_down:
                return
            self._shut_down = True
            self._closed = True
            thread = self._thread
        errors: list[str] = []
        try:
            if thread is None or not thread.is_alive() or threading.current_thread() is thread:
                errors = self._shutdown_steps()
            else:
                errors = self._submit(self._shutdown_steps, timeout=self.SHUTDOWN_TIMEOUT)
        except Exception as exc:
            logger.exception("[HostController] shutdown dispatch failed")
            errors.append(f"worker: {exc}")
        finally:
            # FIFO: any steps job already queued runs before this sentinel.
            self._queue.put(_STOP)
        if thread is not None and threading.current_thread() is not thread:
            thread.join(timeout=5.0)
        if errors:
            summary = "; ".join(errors)
            logger.error("[HostController] shutdown finished with errors: %s", summary)
            raise RuntimeError(f"shutdown completed with {len(errors)} error(s): {summary}")

    def _shutdown_steps(self) -> list[str]:
        errors: list[str] = []
        steps: list[tuple[str, Callable[[], None]]] = [
            ("provider", lambda: setattr(self, "_provider", None)),
            ("listener", self._cancel_listener),
            ("watcher", self._watcher.stop),
            ("tracker", self._tracker.stop),
            ("spoofer", self._spoofer.stop),
            ("limiter", self._limiter.cleanup),
            ("monitor", self._monitor.stop),
            ("bus", self._bus.stop),
        ]
        for name, fn in steps:
            try:
                fn()
            except Exception as exc:
                logger.exception("[HostController] shutdown step %s failed", name)
                errors.append(f"{name}: {exc}")
        return errors

    def _cancel_listener(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.cancel()

    def set_policy_provider(self, provider: Optional[PolicyProvider]) -> None:
        self.call(lambda: setattr(self, "_provider", provider))

    # -- worker plumbing -------------------------------------------------

    def _run(self) -> None:
        last_tick = self._clock()
        while True:
            try:
                job = self._queue.get(timeout=self._tick_interval)
            except queue.Empty:
                job = None
            if job is _STOP:
                return
            if job is not None:
                self._run_job(job)
            now = self._clock()
            if now - last_tick >= self._tick_interval:
                last_tick = now
                self._tick(now)

    def _run_job(self, job: _Job) -> None:
        try:
            job.result = job.fn()
        except Exception as exc:
            if job.waiter:
                job.error = exc
            else:
                logger.exception("[HostController] queued handler failed")
        finally:
            job.done.set()

    def _submit(self, fn: Callable[[], T], timeout: float) -> T:
        thread = self._thread
        if thread is None or not thread.is_alive():
            raise RuntimeError("host controller is not running")
        job = _Job(fn, waiter=True)
        self._queue.put(job)
        if not job.done.wait(timeout):
            raise TimeoutError(f"host controller call timed out after {timeout}s")
        if job.error is not None:
            raise job.error
        return job.result

    def call(self, fn: Callable[[], T], timeout: float = 10.0) -> T:
        if threading.current_thread() is self._thread:
            return fn()
        if self._closed:
            raise RuntimeError("host controller is shut down")
        return self._submit(fn, timeout)

    def enqueue(self, fn: Callable[[], None]) -> None:
        if self._closed:
            logger.warning("[HostController] dropped handler after shutdown")
            return
        self._queue.put(_Job(fn, waiter=False))

    def _guard(self, label: str, fn: Callable[..., Any], *args: Any) -> bool:
        try:
            fn(*args)
            return True
        except Exception:
            logger.exception("[HostController] %s failed", label)
            return False

    def _tick(self, now: float) -> None:
        self._guard("registry sweep", self._registry.sweep_states, now)
        self._guard("registry prune", self._registry.prune_addresses, now)
        provider = self._provider
        if provider is not None:
            self._guard("provider tick", provider.tick, now)

    # -- public API (submit and wait) ------------------------------------

    def register_host(self, host: Host) -> None:
        self.call(lambda: self._do_register(host))

    def unregister_host(self, host: Host) -> None:
        self.call(lambda: self._do_unregister(host))

    def apply_effective(self, host: Host, direction: Direction, spec: PolicySpec) -> None:
        self.call(lambda: self._do_apply_effective(host, direction, spec))

    def free(self, host: Host, direction: Direction = Direction.BOTH) -> None:
        self.call(lambda: self._do_free(host, direction))

    def handle_addresses_changed(self, host: Host, old, new) -> None:
        old_t, new_t = tuple(old), tuple(new)
        self.call(lambda: self._do_addresses(host, old_t, new_t))

    # -- worker-only internals -------------------------------------------

    def _is_protected(self, host: Host) -> bool:
        if host.mac == self.gateway_mac:
            return True
        protected = {self.gateway_ip, self.attacker_ip}
        return host.ip in protected or any(a.address in protected for a in host.addresses)

    def _do_register(self, host: Host) -> None:
        self._watcher.add(host)
        self._sync_tracking(host)

    def _do_unregister(self, host: Host) -> None:
        self._watcher.remove(host)
        self._sync_tracking(host)

    def _do_apply_effective(self, host: Host, direction: Direction, spec: PolicySpec) -> None:
        if not isinstance(spec, PolicySpec):
            raise TypeError("spec must be a PolicySpec")
        directions = _resolve(direction)
        if spec.kind is not PolicyKind.NONE and self._is_protected(host):
            raise ValueError(f"refusing to police gateway/attacker host {host.mac}")
        prev = {d: host.policy_for(d) for d in directions}
        applied: list[Direction] = []
        try:
            for d in directions:
                self._limiter.apply(host, d, spec)
                applied.append(d)
            for d in directions:
                host.set_policy(d, spec)
            self._sync_tracking(host)
        except Exception:
            for d in applied:
                self._guard("limiter rollback", self._limiter.apply, host, d, prev[d])
            for d in directions:
                host.set_policy(d, prev[d])
            raise

    def _do_free(self, host: Host, direction: Direction) -> None:
        directions = _resolve(direction)
        if not directions:
            return
        self._limiter.clear(host, direction)
        for d in directions:
            host.set_policy(d, PolicySpec.none())
        self._sync_tracking(host)

    def _do_addresses(self, host: Host, old: tuple, new: tuple) -> None:
        old_primary = next((a.address for a in old if a.family == 4), None)
        old_v6 = tuple(a.address for a in old if a.family == 6)
        if host.mac in self._spoofed:
            self._guard("spoofer update", self._spoofer.update_host, host, old_primary, old_v6)
        if not self._limiter.state(host).empty:
            self._guard("limiter refresh", self._limiter.refresh_addresses, host, old, new)
        if host.mac in self._monitored:
            self._guard("monitor replace", self._monitor.replace_addresses, host, old, new)
            self._guard("tracker refresh", self._refresh_tracker, host)
        self._notify_provider("handle_discovery", host)

    def _refresh_tracker(self, host: Host) -> None:
        self._tracker.remove_host(host)
        self._tracker.add_host(host, self._on_ip_change)

    def _sync_tracking(self, host: Host) -> None:
        policy = _has_policy(host)
        self._sync_spoofer(host, policy)
        self._sync_monitor(host, policy or host.watched)

    def _sync_spoofer(self, host: Host, want: bool) -> None:
        if not want:
            self._drop_spoofer(host)
            return
        if host.mac in self._spoofed:
            return
        self._spoofer.add(host)
        self._spoofed.add(host.mac)

    def _drop_spoofer(self, host: Host) -> None:
        if host.mac not in self._spoofed:
            return
        self._spoofer.remove(host)
        self._spoofed.discard(host.mac)

    def _sync_monitor(self, host: Host, want: bool) -> None:
        if not want:
            self._drop_monitor(host)
            return
        if host.mac in self._monitored:
            return
        self._monitor.add(host)
        try:
            self._tracker.add_host(host, self._on_ip_change)
        except Exception:
            self._guard("monitor rollback", self._monitor.remove, host)
            raise
        self._monitored[host.mac] = host

    def _drop_monitor(self, host: Host) -> None:
        if host.mac not in self._monitored:
            return
        errors: list[Exception] = []
        for fn in (lambda: self._monitor.remove(host), lambda: self._tracker.remove_host(host)):
            try:
                fn()
            except Exception as exc:
                logger.exception("[HostController] monitor drop step failed for %s", host.mac)
                errors.append(exc)
        self._monitored.pop(host.mac, None)
        if errors:
            raise errors[0]

    def _on_ip_change(self, host: Host, old_ip: str, new_ip: str) -> None:
        """Bus-thread tracker callback: enqueue-only.

        Task 18 E7 (ruling 2) hard requirement: the reconcile must run on the
        worker thread via enqueue, not log-only. The body is a single
        ``enqueue`` call — no component or kernel calls on the bus thread.
        """
        old_addrs = [HostAddress(4, old_ip)] if old_ip else []
        new_addrs = [HostAddress(4, new_ip)] if new_ip else []
        self.enqueue(
            lambda: self._reconcile_ip_change(host, old_addrs, new_addrs)
        )

    def _reconcile_ip_change(
        self, host: Host, old_addrs: list, new_addrs: list
    ) -> None:
        """Worker-thread reconcile for a tracker-observed IP move.

        Runs the addresses-changed path (spoofer/limiter/monitor refresh) and
        records the observation in the registry.
        """
        old_t, new_t = tuple(old_addrs), tuple(new_addrs)
        if old_t == new_t:
            return
        self._do_addresses(host, old_t, new_t)
        obs = HostObservation(
            mac=host.mac,
            addresses=new_t,
            observed_at=self._clock(),
        )
        self._registry.observe(obs)

    def _notify_provider(self, method: str, host: Host) -> None:
        provider = self._provider
        if provider is None:
            return
        self._guard(f"provider {method}", getattr(provider, method), host)

    # -- registry events (any thread; enqueue only) ----------------------

    def _on_registry_update(self, update: HostUpdate) -> None:
        self.enqueue(lambda: self._handle_update(update))

    def _handle_update(self, update: HostUpdate) -> None:
        host = update.host
        if update.kind in (HostUpdateKind.NEW, HostUpdateKind.UPDATED):
            if host.state is HostState.GHOST:
                return
            self._guard("reconcile", self._reconcile, host)
            self._notify_provider("handle_discovery", host)
        elif update.kind is HostUpdateKind.ADDRESSES:
            self._do_addresses(host, update.old_addresses, update.new_addresses)
        elif update.kind is HostUpdateKind.GONE:
            self._on_gone(host)

    def _reconcile(self, host: Host) -> None:
        for d in _SINGLE:
            want = host.policy_for(d)
            have = self._limiter.state(host).slot(d)
            if want.kind is PolicyKind.NONE:
                if have is not None:
                    self._limiter.clear(host, d)
            elif have is None:
                self._limiter.apply(host, d, want)
        self._sync_tracking(host)

    def _on_gone(self, host: Host) -> None:
        if not self._limiter.state(host).empty:
            self._guard("limiter clear", self._limiter.clear, host, Direction.BOTH)
        self._guard("spoofer drop", self._drop_spoofer, host)
        self._guard("monitor drop", self._drop_monitor, host)
        # Policy bindings (host.upload_policy/download_policy) are kept on purpose.
        self._notify_provider("handle_lost", host)

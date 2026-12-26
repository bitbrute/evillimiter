from __future__ import annotations

import math
import threading
from collections import deque
from typing import Callable, Optional, Sequence, Union

from evillimiter.networking.command_runner import RecordedCall
from evillimiter.networking.errors import CommandError, CommandResult
from evillimiter.networking.packet_bus import (
    BusStats,
    PacketFrame,
    PacketKind,
    Subscription,
    coerce_packet_kind,
)


class FakeCommandRunner:
    def __init__(self) -> None:
        self.calls: list[RecordedCall] = []
        self._queued_results: deque[CommandResult] = deque()
        self._failures: list[
            tuple[Callable[[RecordedCall], bool], CommandResult]
        ] = []

    def queue(self, *results: CommandResult) -> None:
        self._queued_results.extend(results)

    def fail_on(
        self,
        predicate: Callable[[RecordedCall], bool],
        result: CommandResult,
    ) -> None:
        self._failures.append((predicate, result))

    def run(
        self,
        argv: Sequence[str],
        *,
        root: bool = True,
        input_text: Optional[str] = None,
        timeout: float = 10.0,
        check: bool = False,
    ) -> CommandResult:
        call = RecordedCall(
            argv=tuple(argv),
            root=root,
            input_text=input_text,
        )
        self.calls.append(call)

        result = None
        for predicate, failure in self._failures:
            if predicate(call):
                result = failure
                break
        if result is None:
            if self._queued_results:
                result = self._queued_results.popleft()
            else:
                result = CommandResult(0, "", "")

        if check and not result.ok:
            raise CommandError(result)
        return result


__all__ = [
    "FakeCommandRunner",
    "FakePacketBus",
    "RecordedCall",
]


class FakePacketBus:
    """In-memory ``PacketBus`` double for consumer unit tests.

    Supports the same ``subscribe``, ``add_timer`` and ``send_frame`` methods
    as the real bus.  Tests drive frame delivery with :meth:`emit` and periodic
    timers with :meth:`tick_timers`.  ``subscriptions`` is the live list of
    active frame and timer subscriptions; ``sent`` records every raw frame
    passed to ``send_frame``.
    """

    def __init__(
        self,
        interface: str = "eth0",
        *,
        local_mac: Optional[str] = None,
        **_: object,
    ) -> None:
        self.interface = interface
        self.local_mac = local_mac.lower() if isinstance(local_mac, str) else local_mac
        self.sent: list[bytes] = []
        self.subscriptions: list[Subscription] = []
        self._lock = threading.RLock()
        self._stats_lock = threading.Lock()
        self._received = 0
        self._dispatched = 0
        self._callback_errors = 0

    def subscribe(
        self, kind: Union[PacketKind, str], callback: Callable[[PacketFrame], None]
    ) -> Subscription:
        resolved = coerce_packet_kind(kind)
        if not callable(callback):
            raise TypeError("callback must be callable")
        subscription = Subscription(
            kind=resolved,
            callback=callback,
            on_cancel=self._remove_subscription,
        )
        with self._lock:
            self.subscriptions.append(subscription)
        return subscription

    def add_timer(
        self, interval: float, callback: Callable[[], None]
    ) -> Subscription:
        if (
            isinstance(interval, bool)
            or not isinstance(interval, (int, float))
            or not math.isfinite(interval)
            or interval <= 0
        ):
            raise ValueError(
                f"interval must be a positive finite number: {interval!r}"
            )
        if not callable(callback):
            raise TypeError("callback must be callable")
        subscription = Subscription(
            interval=float(interval),
            callback=callback,
            on_cancel=self._remove_subscription,
        )
        with self._lock:
            self.subscriptions.append(subscription)
        return subscription

    def _remove_subscription(self, subscription: Subscription) -> None:
        with self._lock:
            try:
                self.subscriptions.remove(subscription)
            except ValueError:
                pass

    def send_frame(self, raw: bytes) -> None:
        data = bytes(raw)
        with self._lock:
            self.sent.append(data)

    def start(self) -> None:
        return None

    def stop(self, timeout: float = 2.0) -> None:
        with self._lock:
            subscriptions = list(self.subscriptions)
            self.subscriptions.clear()
        for subscription in subscriptions:
            subscription._mark_cancelled()

    def emit(self, frame: PacketFrame) -> None:
        kinds = _frame_kinds(frame)
        with self._lock:
            self._received += 1
            self._dispatched += 1
            candidates = [
                subscription
                for subscription in self.subscriptions
                if subscription.interval is None
                and subscription.kind is not None
                and (
                    subscription.kind is PacketKind.ALL
                    or subscription.kind in kinds
                )
            ]
        for subscription in candidates:
            if not subscription.active:
                continue
            try:
                subscription.callback(frame)
            except Exception:
                self._bump_callback_error()

    def tick_timers(self) -> None:
        with self._lock:
            timers = [
                subscription
                for subscription in self.subscriptions
                if subscription.interval is not None
            ]
        for timer in timers:
            if not timer.active:
                continue
            try:
                timer.callback()
            except Exception:
                self._bump_callback_error()

    @property
    def stats(self) -> BusStats:
        with self._stats_lock:
            return BusStats(
                received=self._received,
                dispatched=self._dispatched,
                dropped=0,
                callback_errors=self._callback_errors,
            )

    def _bump_callback_error(self) -> None:
        with self._stats_lock:
            self._callback_errors += 1


def _frame_kinds(frame: PacketFrame) -> set[PacketKind]:
    kinds: set[PacketKind] = set()
    ethernet = getattr(frame, "ethernet", None)
    ethertype = getattr(ethernet, "ethertype", None)
    if ethertype == 0x0806:
        kinds.add(PacketKind.ARP)
    elif ethertype == 0x0800:
        kinds.add(PacketKind.IPV4)
    elif ethertype == 0x86DD:
        kinds.add(PacketKind.IPV6)

    if getattr(frame, "arp", None) is not None:
        kinds.add(PacketKind.ARP)
    if getattr(frame, "ipv4", None) is not None:
        kinds.add(PacketKind.IPV4)
    if getattr(frame, "ipv6", None) is not None:
        kinds.add(PacketKind.IPV6)
    if getattr(frame, "dhcp", None) is not None:
        kinds.add(PacketKind.DHCP)

    dns = getattr(frame, "dns", None)
    if dns is not None:
        udp = getattr(frame, "udp", None)
        src_port = getattr(udp, "src_port", None)
        dst_port = getattr(udp, "dst_port", None)
        ports = {src_port, dst_port}
        if 53 in ports:
            kinds.add(PacketKind.DNS)
        if 5353 in ports:
            kinds.add(PacketKind.MDNS)
        if 53 not in ports and 5353 not in ports:
            kinds.add(PacketKind.DNS)

    if getattr(frame, "ssdp", None) is not None:
        kinds.add(PacketKind.SSDP)
    if getattr(frame, "ndp", None) is not None:
        kinds.add(PacketKind.NDP)
    return kinds

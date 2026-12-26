"""Single-socket AF_PACKET capture/dispatch bus for evillimiter-v2.

One raw packet socket is bound once and read by one dispatcher thread.  The
dispatcher parses each frame with the bounded parsers in ``packet_parser`` and
``app_parsers``, classifies it into one or more :class:`PacketKind` values, and
delivers an immutable :class:`PacketFrame` to matching subscribers.  Periodic
timers are serviced by the same thread, so consumers need no per-feature
sniffing threads or ad-hoc timers.

Callbacks run on the dispatcher thread and must be non-blocking: no
subprocesses, network I/O, or sleeps.  Callback exceptions are isolated and
counted rather than allowed to stop capture.
"""

from __future__ import annotations

import ctypes
import logging
import math
import socket
import threading
import time
from dataclasses import dataclass, replace
from enum import Enum
from typing import Callable, Optional, Union

from evillimiter.networking.app_parsers import (
    DhcpMessage,
    DnsMessage,
    NdpMessage,
    SsdpMessage,
    parse_dhcp,
    parse_dns,
    parse_ipv6_ndp,
    parse_ndp,
    parse_ssdp,
)
from evillimiter.networking.packet_parser import (
    ArpMessage,
    EthernetFrame,
    IPv4Packet,
    IPv6Packet,
    UDPDatagram,
    mac_int,
    parse_arp,
    parse_ethernet,
    parse_ipv4,
    parse_ipv6,
    parse_udp,
)

logger = logging.getLogger(__name__)

_ETH_P_ARP = 0x0806
_ETH_P_IPV4 = 0x0800
_ETH_P_IPV6 = 0x86DD
_IPPROTO_UDP = 17
_IPPROTO_ICMPV6 = 58

_SO_ATTACH_FILTER = getattr(socket, "SO_ATTACH_FILTER", 26)

_MAX_COUNTER = (1 << 63) - 1
_MAX_TIMEOUT = 0.05
_RECV_BUFFER_SIZE = 65536


class PacketKind(Enum):
    ARP = "arp"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DHCP = "dhcp"
    DNS = "dns"
    MDNS = "mdns"
    SSDP = "ssdp"
    NDP = "ndp"
    ALL = "all"


class LinkDirection(Enum):
    TO_LOCAL = "to_local"
    FROM_LOCAL = "from_local"
    FOREIGN = "foreign"


@dataclass(frozen=True)
class PacketFrame:
    timestamp: float
    interface: str
    direction: LinkDirection
    wire_len: int
    ethernet: EthernetFrame
    arp: Optional[ArpMessage] = None
    ipv4: Optional[IPv4Packet] = None
    ipv6: Optional[IPv6Packet] = None
    udp: Optional[UDPDatagram] = None
    dhcp: Optional[DhcpMessage] = None
    dns: Optional[DnsMessage] = None
    ssdp: Optional[SsdpMessage] = None
    ndp: Optional[NdpMessage] = None


_Callback = Callable[[PacketFrame], None]
_TimerCallback = Callable[[], None]


@dataclass(frozen=True)
class BusStats:
    received: int = 0
    dispatched: int = 0
    dropped: int = 0
    callback_errors: int = 0


def _monotonic() -> float:
    """Indirection over ``time.monotonic`` for deterministic timer tests."""
    return time.monotonic()


def coerce_packet_kind(kind: Union[PacketKind, str]) -> PacketKind:
    if isinstance(kind, PacketKind):
        return kind
    if isinstance(kind, str):
        normalized = kind.strip()
        for member in PacketKind:
            if member.name.lower() == normalized.lower():
                return member
        for member in PacketKind:
            if member.value.lower() == normalized.lower():
                return member
    raise ValueError(f"invalid packet kind: {kind!r}")


def _normalize_mac(mac: str) -> str:
    try:
        value = mac_int(mac)
    except (TypeError, ValueError):
        raise ValueError(f"invalid local_mac: {mac!r}") from None
    return ":".join(f"{octet:02x}" for octet in value.to_bytes(6, "big"))


def _validate_interval(interval: float) -> float:
    if (
        isinstance(interval, bool)
        or not isinstance(interval, (int, float))
        or not math.isfinite(interval)
        or interval <= 0
    ):
        raise ValueError(f"interval must be a positive finite number: {interval!r}")
    return float(interval)


class Subscription:
    """Handle for a frame subscription or bus timer."""

    __slots__ = (
        "_active",
        "_callback",
        "_interval",
        "_kind",
        "_lock",
        "_next_due",
        "_on_cancel",
    )

    def __init__(
        self,
        *,
        kind: Optional[PacketKind] = None,
        callback: Union[_Callback, _TimerCallback, None] = None,
        interval: Optional[float] = None,
        on_cancel: Optional[Callable[["Subscription"], None]] = None,
    ) -> None:
        self._kind = kind
        self._callback = callback
        self._interval = interval
        self._next_due: Optional[float] = None
        self._on_cancel = on_cancel
        self._active = True
        self._lock = threading.Lock()

    @property
    def kind(self) -> Optional[PacketKind]:
        return self._kind

    @property
    def callback(self):
        return self._callback

    @property
    def interval(self) -> Optional[float]:
        return self._interval

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    def cancel(self) -> None:
        with self._lock:
            if not self._active:
                return
            self._active = False
            callback = self._on_cancel
            self._on_cancel = None
        if callback is not None:
            callback(self)

    def _mark_cancelled(self) -> None:
        with self._lock:
            self._active = False
            self._on_cancel = None


def _build_bpf_program() -> list[tuple[int, int, int, int]]:
    """Classic BPF accepting ARP/IPv4/IPv6 plus VLAN-tagged variants."""
    # BPF_LD|BPF_H|BPF_ABS, BPF_JMP|BPF_JEQ|BPF_K, BPF_RET|BPF_K
    load_half = 0x28
    jeq = 0x15
    ret = 0x06
    accept = 0xFFFFFFFF
    program: list[tuple[int, int, int, int]] = [(load_half, 0, 0, 12)]
    for ethertype in (
        _ETH_P_IPV4,
        _ETH_P_ARP,
        _ETH_P_IPV6,
        0x8100,
        0x88A8,
        0x9100,
    ):
        program.append((jeq, 0, 1, ethertype))
        program.append((ret, 0, 0, accept))
    program.append((ret, 0, 0, 0))
    return program


def _attach_classic_bpf(sock: socket.socket) -> None:
    """Attach a classic BPF filter if the kernel/socket supports it."""

    class _SockFilter(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_ushort),
            ("jt", ctypes.c_ubyte),
            ("jf", ctypes.c_ubyte),
            ("k", ctypes.c_uint32),
        ]

    class _SockFprog(ctypes.Structure):
        _fields_ = [
            ("len", ctypes.c_ushort),
            ("filter", ctypes.POINTER(_SockFilter)),
        ]

    instructions = _build_bpf_program()
    array_type = _SockFilter * len(instructions)
    filters = array_type(
        *[
            _SockFilter(code=code, jt=jt, jf=jf, k=k)
            for code, jt, jf, k in instructions
        ]
    )
    program = _SockFprog(len=len(instructions), filter=filters)
    sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, bytes(program))


class PacketBus:
    """Single-socket packet capture, classification, and dispatch bus."""

    def __init__(
        self,
        interface: str,
        *,
        local_mac: str,
        socket_factory: Optional[Callable[..., socket.socket]] = None,
        filter_bpf: bool = True,
    ) -> None:
        if not isinstance(interface, str) or not interface:
            raise ValueError(f"invalid interface: {interface!r}")
        self.interface = interface
        self.local_mac = _normalize_mac(local_mac)
        self._socket_factory = socket_factory
        self._filter_bpf = bool(filter_bpf)

        self._lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self._log_lock = threading.Lock()

        self._frame_subscriptions: list[Subscription] = []
        self._timers: list[Subscription] = []
        self._socket: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._stopping = False
        self._buffer = bytearray(_RECV_BUFFER_SIZE)

        self._received = 0
        self._dispatched = 0
        self._dropped = 0
        self._callback_errors = 0
        self._last_error_log: Optional[float] = None

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._socket is not None:
                self._close_socket()
            self._stop_event.clear()
            sock = self._create_socket()
            self._socket = sock
            thread = threading.Thread(
                target=self._run,
                name=f"evillimiter-packet-bus-{self.interface}",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        with self._lock:
            self._stopping = True
            subscriptions = list(self._frame_subscriptions) + list(self._timers)
            self._frame_subscriptions.clear()
            self._timers.clear()
        for subscription in subscriptions:
            subscription._mark_cancelled()

        self._close_socket()

        thread = None
        with self._lock:
            thread = self._thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout)

        with self._lock:
            if self._thread is thread:
                self._thread = None
            self._stopping = False

    def _create_socket(self) -> socket.socket:
        if self._socket_factory is None:
            eth_p_all = getattr(socket, "ETH_P_ALL", 0x0003)
            sock = socket.socket(
                socket.AF_PACKET,
                socket.SOCK_RAW,
                socket.htons(eth_p_all),
            )
        else:
            try:
                sock = self._socket_factory()
            except TypeError as first_error:
                # Also accept factories declared with socket()'s arguments.
                eth_p_all = getattr(socket, "ETH_P_ALL", 0x0003)
                try:
                    sock = self._socket_factory(
                        socket.AF_PACKET,
                        socket.SOCK_RAW,
                        socket.htons(eth_p_all),
                    )
                except TypeError:
                    raise first_error

        try:
            sock.bind((self.interface, 0))
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

        if self._filter_bpf:
            try:
                _attach_classic_bpf(sock)
            except Exception as exc:  # fallback to user-space classification
                logger.debug(
                    "classic BPF attach failed on %s; using user-space filter: %s",
                    self.interface,
                    exc,
                )
        return sock

    def _close_socket(self) -> None:
        with self._lock:
            sock = self._socket
            self._socket = None
        if sock is None:
            return
        try:
            sock.close()
        except OSError:
            pass

    # -- subscriptions / timers -------------------------------------------

    def subscribe(
        self, kind: Union[PacketKind, str], callback: _Callback
    ) -> Subscription:
        resolved_kind = coerce_packet_kind(kind)
        if not callable(callback):
            raise TypeError("callback must be callable")
        subscription = Subscription(
            kind=resolved_kind,
            callback=callback,
            on_cancel=self._remove_subscription,
        )
        with self._lock:
            if self._stopping:
                subscription._mark_cancelled()
            else:
                self._frame_subscriptions.append(subscription)
        return subscription

    def add_timer(
        self, interval: float, callback: _TimerCallback
    ) -> Subscription:
        step = _validate_interval(interval)
        if not callable(callback):
            raise TypeError("callback must be callable")
        subscription = Subscription(
            interval=step,
            callback=callback,
            on_cancel=self._remove_subscription,
        )
        with self._lock:
            if self._stopping:
                subscription._mark_cancelled()
            else:
                subscription._next_due = _monotonic() + step
                self._timers.append(subscription)
        return subscription

    def _remove_subscription(self, subscription: Subscription) -> None:
        with self._lock:
            for collection in (self._frame_subscriptions, self._timers):
                try:
                    collection.remove(subscription)
                except ValueError:
                    pass

    # -- sending -----------------------------------------------------------

    def send_frame(self, raw: bytes) -> None:
        data = bytes(raw)
        with self._lock:
            sock = self._socket
        if sock is None:
            raise RuntimeError("PacketBus is not running")
        with self._send_lock:
            total = 0
            while True:
                chunk = data if total == 0 else data[total:]
                sent = sock.send(chunk)
                if sent is None:
                    return
                if sent < 0:
                    raise OSError("socket send failed")
                total += sent
                if total >= len(data):
                    return
                if sent == 0:
                    raise OSError("socket send returned 0 bytes")

    # -- stats / reporting -------------------------------------------------

    @property
    def stats(self) -> BusStats:
        with self._stats_lock:
            return BusStats(
                received=self._received,
                dispatched=self._dispatched,
                dropped=self._dropped,
                callback_errors=self._callback_errors,
            )

    def _bump_stat(self, name: str) -> None:
        with self._stats_lock:
            current = getattr(self, name)
            if current < _MAX_COUNTER:
                setattr(self, name, current + 1)

    def _record_callback_error(self, exc: Exception) -> None:
        self._bump_stat("_callback_errors")
        now = _monotonic()
        should_log = False
        with self._log_lock:
            if self._last_error_log is None or now - self._last_error_log >= 1.0:
                self._last_error_log = now
                should_log = True
        if should_log:
            logger.warning("PacketBus subscriber callback failed: %r", exc)

    # -- dispatcher loop ---------------------------------------------------

    def _run(self) -> None:
        sock = self._socket
        if sock is None:
            return
        while not self._stop_event.is_set():
            try:
                self._run_due_timers(_monotonic())
                timeout = self._compute_timeout(_monotonic())
                sock.settimeout(timeout)
                try:
                    count = sock.recv_into(self._buffer)
                except (socket.timeout, TimeoutError):
                    continue
                except BlockingIOError:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    break
                if count is None or count <= 0:
                    continue
                # Copy out of the reusable receive buffer before callbacks.
                raw = bytes(memoryview(self._buffer)[:count])
                self._handle_raw(raw)
            except Exception as exc:  # pragma: no cover - defensive loop guard
                if self._stop_event.is_set():
                    break
                logger.warning("PacketBus dispatcher error: %r", exc)
                time.sleep(0.01)

    def _compute_timeout(self, now: float) -> float:
        with self._lock:
            deadlines = [
                timer._next_due
                for timer in self._timers
                if timer._next_due is not None and timer._active
            ]
        if not deadlines:
            return _MAX_TIMEOUT
        next_due = min(deadlines)
        remaining = next_due - now
        if remaining <= 0:
            return 0.0
        return min(_MAX_TIMEOUT, remaining)

    def _run_due_timers(self, now: float) -> None:
        due: list[Subscription] = []
        with self._lock:
            for timer in self._timers:
                if not timer._active or timer._next_due is None:
                    continue
                interval = timer._interval
                if interval is None or interval <= 0:
                    continue
                if timer._next_due <= now:
                    missed = int((now - timer._next_due) // interval) + 1
                    timer._next_due += missed * interval
                    due.append(timer)
        for timer in due:
            if not timer.active:
                continue
            try:
                timer.callback()
            except Exception as exc:
                self._record_callback_error(exc)

    def _handle_raw(self, raw: bytes) -> None:
        self._bump_stat("_received")
        timestamp = _monotonic()
        try:
            classified = self._classify_frame(raw, timestamp)
        except Exception:
            classified = None
        if classified is None:
            self._bump_stat("_dropped")
            return
        frame, kinds = classified
        self._bump_stat("_dispatched")
        self._dispatch(frame, kinds)

    def _classify_frame(
        self, raw: bytes, timestamp: float
    ) -> Optional[tuple[PacketFrame, frozenset[PacketKind]]]:
        ethernet = parse_ethernet(raw)
        if ethernet is None:
            return None

        if ethernet.dst_mac == self.local_mac:
            direction = LinkDirection.TO_LOCAL
        elif ethernet.src_mac == self.local_mac:
            direction = LinkDirection.FROM_LOCAL
        else:
            direction = LinkDirection.FOREIGN

        kinds: set[PacketKind] = set()
        arp = ipv4 = ipv6 = udp = dhcp = dns = ssdp = ndp = None

        if ethernet.ethertype == _ETH_P_ARP:
            arp = parse_arp(ethernet.payload)
            if arp is None:
                return None
            kinds.add(PacketKind.ARP)
        elif ethernet.ethertype == _ETH_P_IPV4:
            ipv4 = parse_ipv4(ethernet.payload)
            if ipv4 is None:
                return None
            kinds.add(PacketKind.IPV4)
            if ipv4.protocol == _IPPROTO_UDP and not _ipv4_is_fragment(
                ethernet.payload, ipv4
            ):
                udp = parse_udp(ipv4.payload)
                if udp is None:
                    return None
                app = _classify_udp_apps(udp)
                if app is None:
                    return None
                app_kinds, dhcp, dns, ssdp = app
                kinds.update(app_kinds)
        elif ethernet.ethertype == _ETH_P_IPV6:
            ipv6 = parse_ipv6(ethernet.payload)
            if ipv6 is None:
                return None
            kinds.add(PacketKind.IPV6)
            if not ipv6.is_fragment:
                if ipv6.next_header == _IPPROTO_UDP:
                    udp = parse_udp(ipv6.payload)
                    if udp is None:
                        return None
                    app = _classify_udp_apps(udp)
                    if app is None:
                        return None
                    app_kinds, dhcp, dns, ssdp = app
                    kinds.update(app_kinds)
                elif ipv6.next_header == _IPPROTO_ICMPV6:
                    first = ipv6.payload[0] if ipv6.payload else None
                    if first in (134, 135, 136):
                        ndp = parse_ipv6_ndp(raw)
                        if ndp is None:
                            ndp = parse_ndp(ipv6.payload)
                            if ndp is not None and ndp.src_ip is None:
                                ndp = replace(ndp, src_ip=ipv6.src_ip)
                        if ndp is None:
                            return None
                        kinds.add(PacketKind.NDP)
        else:
            return None

        frame = PacketFrame(
            timestamp=timestamp,
            interface=self.interface,
            direction=direction,
            wire_len=ethernet.wire_len,
            ethernet=ethernet,
            arp=arp,
            ipv4=ipv4,
            ipv6=ipv6,
            udp=udp,
            dhcp=dhcp,
            dns=dns,
            ssdp=ssdp,
            ndp=ndp,
        )
        return frame, frozenset(kinds)

    def _dispatch(
        self, frame: PacketFrame, kinds: frozenset[PacketKind]
    ) -> None:
        with self._lock:
            candidates = [
                subscription
                for subscription in self._frame_subscriptions
                if subscription.kind is PacketKind.ALL
                or subscription.kind in kinds
            ]
        for subscription in candidates:
            if not subscription.active:
                continue
            try:
                subscription.callback(frame)
            except Exception as exc:
                self._record_callback_error(exc)


def _ipv4_is_fragment(raw_ipv4: bytes, packet: IPv4Packet) -> bool:
    if packet.fragment_offset != 0:
        return True
    if len(raw_ipv4) < 8:
        return False
    flags_and_offset = int.from_bytes(raw_ipv4[6:8], "big")
    return bool(flags_and_offset & 0x2000)  # MF flag


def _classify_udp_apps(
    udp: UDPDatagram,
) -> Optional[
    tuple[
        set[PacketKind],
        Optional[DhcpMessage],
        Optional[DnsMessage],
        Optional[SsdpMessage],
    ]
]:
    ports = {udp.src_port, udp.dst_port}
    kinds: set[PacketKind] = set()
    dhcp = dns = ssdp = None

    if 67 in ports or 68 in ports:
        dhcp = parse_dhcp(udp.payload)
        if dhcp is None:
            return None
        kinds.add(PacketKind.DHCP)

    if 53 in ports or 5353 in ports:
        dns = parse_dns(udp.payload)
        if dns is None:
            return None
        if 53 in ports:
            kinds.add(PacketKind.DNS)
        if 5353 in ports:
            kinds.add(PacketKind.MDNS)

    if 1900 in ports:
        ssdp = parse_ssdp(udp.payload)
        if ssdp is None:
            return None
        kinds.add(PacketKind.SSDP)

    return kinds, dhcp, dns, ssdp


__all__ = [
    "BusStats",
    "LinkDirection",
    "PacketBus",
    "PacketFrame",
    "PacketKind",
    "Subscription",
]

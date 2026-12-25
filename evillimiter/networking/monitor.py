"""Per-host bandwidth monitor fed by the shared packet bus.

Frames arrive on the bus thread via ``handle_frame``; the rate timer runs on
the same thread.  Only frames delivered to the local MAC are counted, so each
packet is seen once: upload is ``TO_LOCAL`` with the host as source, download
is ``TO_LOCAL`` with the host as destination.  Bytes are IP-level lengths, not
Ethernet wire length, so padding and VLAN tags do not inflate totals.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Optional, Tuple

from evillimiter.networking.host import Host
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame, PacketKind
from evillimiter.networking.packet_parser import ip_int, parse_ipv4, parse_ipv6
from evillimiter.networking.policy_model import HostAddress
from evillimiter.networking.utils import BitRate, ByteValue

_IndexKey = Tuple[int, int]  # (address family, integer IP)


@dataclass(frozen=True, eq=False)
class BandwidthSnapshot:
    upload_rate: BitRate
    download_rate: BitRate
    upload_total: ByteValue
    download_total: ByteValue
    upload_packets: int
    download_packets: int

    def _key(self) -> tuple:
        return (
            self.upload_rate.rate,
            self.download_rate.rate,
            self.upload_total.value,
            self.download_total.value,
            self.upload_packets,
            self.download_packets,
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BandwidthSnapshot) and self._key() == other._key()

    __hash__ = None  # type: ignore[assignment]


class _Counters:
    __slots__ = (
        "up_bytes",
        "down_bytes",
        "up_packets",
        "down_packets",
        "up_rate",
        "down_rate",
        "last_time",
        "last_up",
        "last_down",
    )

    def __init__(self, now: float) -> None:
        self.up_bytes = 0
        self.down_bytes = 0
        self.up_packets = 0
        self.down_packets = 0
        self.up_rate = 0
        self.down_rate = 0
        self.last_time = now
        self.last_up = 0
        self.last_down = 0


def _ip_length(frame: PacketFrame) -> Optional[Tuple[int, _IndexKey, _IndexKey, int]]:
    """Return (family, src_key, dst_key, ip_length) for a well-formed IP frame."""
    ethernet = frame.ethernet
    if ethernet.ethertype == 0x0800:
        ipv4 = frame.ipv4 or parse_ipv4(ethernet.payload)
        if ipv4 is None:
            return None
        return 4, (4, ipv4.src_ip_int), (4, ipv4.dst_ip_int), ipv4.total_length
    if ethernet.ethertype == 0x86DD:
        ipv6 = frame.ipv6 or parse_ipv6(ethernet.payload)
        if ipv6 is None:
            return None
        return 6, (6, ipv6.src_ip_int), (6, ipv6.dst_ip_int), 40 + ipv6.payload_length
    return None


class BandwidthMonitor:
    def __init__(
        self,
        interface: str,
        bus,
        *,
        local_mac: str,
        interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.interface = interface
        self._bus = bus
        self._local_mac = local_mac.lower()
        self._interval = interval
        self._clock = clock
        self._lock = threading.Lock()
        # Copy-on-write index: replaced wholesale on structural change so the
        # bus thread can read it without holding the lock.
        self._index: Dict[_IndexKey, Host] = {}
        self._hosts: Dict[Host, _Counters] = {}
        self._subscriptions: list = []

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._subscriptions:
            return
        self._subscriptions = [
            self._bus.subscribe(PacketKind.IPV4, self.handle_frame),
            self._bus.subscribe(PacketKind.IPV6, self.handle_frame),
            self._bus.add_timer(self._interval, self._on_tick),
        ]

    def stop(self) -> None:
        subscriptions, self._subscriptions = self._subscriptions, []
        for subscription in subscriptions:
            subscription.cancel()

    # -- host registry -----------------------------------------------------
    def add(self, host: Host) -> None:
        if host.mac == self._local_mac:
            return
        with self._lock:
            if host not in self._hosts:
                self._hosts[host] = _Counters(self._clock())
            index = dict(self._index)
            for address in host.addresses:
                index[self._key(address)] = host
            self._index = index

    def remove(self, host: Host) -> None:
        with self._lock:
            self._hosts.pop(host, None)
            self._index = {
                key: owner for key, owner in self._index.items() if owner != host
            }

    def replace_addresses(
        self,
        host: Host,
        old: Iterable[HostAddress],
        new: Iterable[HostAddress],
    ) -> None:
        with self._lock:
            if host not in self._hosts:
                return
            index = dict(self._index)
            for address in old:
                key = self._key(address)
                if index.get(key) == host:
                    del index[key]
            for address in new:
                index[self._key(address)] = host
            self._index = index

    # -- reads -------------------------------------------------------------
    def snapshot(self, host: Host) -> Optional[BandwidthSnapshot]:
        with self._lock:
            counters = self._hosts.get(host)
            if counters is None:
                return None
            return BandwidthSnapshot(
                upload_rate=BitRate(counters.up_rate),
                download_rate=BitRate(counters.down_rate),
                upload_total=ByteValue(counters.up_bytes),
                download_total=ByteValue(counters.down_bytes),
                upload_packets=counters.up_packets,
                download_packets=counters.down_packets,
            )

    def get(self, host: Host) -> Optional[BandwidthSnapshot]:
        return self.snapshot(host)

    # -- bus callbacks -----------------------------------------------------
    @staticmethod
    def _key(address: HostAddress) -> _IndexKey:
        return (address.family, ip_int(address.address))

    def handle_frame(self, frame: PacketFrame) -> None:
        if frame.direction is not LinkDirection.TO_LOCAL:
            return
        parsed = _ip_length(frame)
        if parsed is None:
            return
        _family, src_key, dst_key, length = parsed
        index = self._index
        upload_owner = index.get(src_key)
        download_owner = index.get(dst_key)
        if upload_owner is None and download_owner is None:
            return
        with self._lock:
            if upload_owner is not None:
                counters = self._hosts.get(upload_owner)
                if counters is not None:
                    counters.up_bytes += length
                    counters.up_packets += 1
            if download_owner is not None:
                counters = self._hosts.get(download_owner)
                if counters is not None:
                    counters.down_bytes += length
                    counters.down_packets += 1

    def _on_tick(self) -> None:
        now = self._clock()
        with self._lock:
            for counters in self._hosts.values():
                elapsed = now - counters.last_time
                if elapsed <= 0:
                    continue
                counters.up_rate = int(
                    (counters.up_bytes - counters.last_up) * 8 / elapsed
                )
                counters.down_rate = int(
                    (counters.down_bytes - counters.last_down) * 8 / elapsed
                )
                counters.last_up = counters.up_bytes
                counters.last_down = counters.down_bytes
                counters.last_time = now


__all__ = ["BandwidthMonitor", "BandwidthSnapshot"]

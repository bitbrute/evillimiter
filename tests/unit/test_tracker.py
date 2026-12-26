"""Unit tests for the PacketBus-driven MACAddressTracker (no root, no sockets)."""

from __future__ import annotations

import struct

from evillimiter.networking.host import Host
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame, PacketKind
from evillimiter.networking.packet_parser import ArpMessage, parse_arp
from evillimiter.networking.policy_model import HostAddress
from evillimiter.networking.tracker import MACAddressTracker
from tests.fakes import FakePacketBus

MAC = "02:00:00:00:00:10"
OTHER_MAC = "02:00:00:00:00:20"
IP_A = "192.168.1.10"
IP_B = "192.168.1.20"
IP_C = "192.168.1.30"


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def make_host(mac: str = MAC, ip: str | None = IP_A) -> Host:
    addresses = [HostAddress(4, ip)] if ip else []
    return Host(mac, addresses)


def arp_frame(
    sender_mac: str = MAC,
    sender_ip: str = IP_B,
    op: int = 2,
    arp: ArpMessage | None = None,
) -> PacketFrame:
    message = arp or ArpMessage(
        op=op,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac="02:00:00:00:00:01",
        target_ip="192.168.1.1",
    )
    return PacketFrame(
        timestamp=0.0,
        interface="eth0",
        direction=LinkDirection.TO_LOCAL,
        wire_len=42,
        ethernet=None,  # type: ignore[arg-type]
        arp=message,
    )


def raw_arp(
    *,
    htype: int = 1,
    ptype: int = 0x0800,
    hlen: int = 6,
    plen: int = 4,
    op: int = 2,
    sender_mac: bytes = bytes.fromhex("020000000010"),
    sender_ip: str = IP_B,
) -> bytes:
    import ipaddress

    return (
        struct.pack("!HHBBH", htype, ptype, hlen, plen, op)
        + sender_mac
        + ipaddress.IPv4Address(sender_ip).packed
        + b"\x02\x00\x00\x00\x00\x01"
        + ipaddress.IPv4Address("192.168.1.1").packed
    )


def make_tracker(clock: FakeClock | None = None):
    bus = FakePacketBus()
    tracker = MACAddressTracker(bus)
    return bus, tracker


def arp_subscriptions(bus: FakePacketBus):
    return [s for s in bus.subscriptions if s.kind is PacketKind.ARP]


def test_ip_change_fires_callback_once_with_old_and_new():
    bus, tracker = make_tracker()
    host = make_host()
    calls = []
    tracker.start()
    tracker.add_host(host, lambda h, old, new: calls.append((h, old, new)))

    bus.emit(arp_frame(sender_ip=IP_B))

    assert calls == [(host, IP_A, IP_B)]


def test_repeated_same_new_ip_does_not_refire():
    clock = FakeClock()
    bus, tracker = make_tracker(clock)
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))

    bus.emit(arp_frame(sender_ip=IP_B))
    clock.now += 1.0
    bus.emit(arp_frame(sender_ip=IP_B))
    bus.emit(arp_frame(sender_ip=IP_B))

    assert calls == [IP_B]


def test_distinct_move_inside_former_window_fires_immediately():
    clock = FakeClock()
    bus, tracker = make_tracker(clock)
    host = make_host()
    calls = []
    tracker.start()
    tracker.add_host(host, lambda h, old, new: calls.append((old, new)))

    bus.emit(arp_frame(sender_ip=IP_B))
    clock.now += 0.1
    bus.emit(arp_frame(sender_ip=IP_C))  # distinct IP: must fire, not be dropped

    assert calls == [(IP_A, IP_B), (IP_B, IP_C)]
    assert tracker.current_ip(host) == IP_C


def test_move_at_exact_boundary_fires():
    clock = FakeClock()
    bus, tracker = make_tracker(clock)
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append((old, new)))

    bus.emit(arp_frame(sender_ip=IP_B))
    clock.now += 0.25
    bus.emit(arp_frame(sender_ip=IP_C))

    assert calls == [(IP_A, IP_B), (IP_B, IP_C)]


def test_moved_then_silent_host_reports_latest_ip():
    clock = FakeClock()
    bus, tracker = make_tracker(clock)
    host = make_host()
    calls = []
    tracker.start()
    tracker.add_host(host, lambda h, old, new: calls.append((old, new)))

    bus.emit(arp_frame(sender_ip=IP_B))
    clock.now += 0.05
    bus.emit(arp_frame(sender_ip=IP_C))
    clock.now += 60.0  # host goes silent on IP C

    assert tracker.current_ip(host) == IP_C  # not stuck on B
    bus.emit(arp_frame(sender_ip=IP_C))  # repeat of latest IP: no-op
    assert calls == [(IP_A, IP_B), (IP_B, IP_C)]


def test_request_and_reply_both_accepted():
    clock = FakeClock()
    bus, tracker = make_tracker(clock)
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))

    bus.emit(arp_frame(sender_ip=IP_B, op=1))
    clock.now += 1.0
    bus.emit(arp_frame(sender_ip=IP_C, op=2))

    assert calls == [IP_B, IP_C]


def test_invalid_hw_proto_length_ignored_by_parser_and_tracker():
    bus, tracker = make_tracker()
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))

    bad = [
        raw_arp(htype=6),
        raw_arp(ptype=0x86DD),
        raw_arp(hlen=8),
        raw_arp(plen=16),
        raw_arp(op=3),
    ]
    for raw in bad:
        assert parse_arp(raw) is None
        bus.emit(_bare_frame())  # bus delivers arp=None for rejected headers

    # Tracker must also reject unsupported op and malformed sender IP itself.
    bus.emit(arp_frame(sender_ip=IP_B, op=3))
    bus.emit(arp_frame(sender_ip="not-an-ip"))

    assert calls == []


def _bare_frame() -> PacketFrame:
    return PacketFrame(
        timestamp=0.0,
        interface="eth0",
        direction=LinkDirection.TO_LOCAL,
        wire_len=42,
        ethernet=None,  # type: ignore[arg-type]
        arp=None,
    )


def test_zero_sender_ip_ignored():
    bus, tracker = make_tracker()
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))

    bus.emit(arp_frame(sender_ip="0.0.0.0"))

    assert calls == []


def test_unknown_mac_ignored():
    bus, tracker = make_tracker()
    calls = []
    tracker.start()
    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))

    bus.emit(arp_frame(sender_mac=OTHER_MAC, sender_ip=IP_B))

    assert calls == []


def test_callback_exception_is_isolated_from_other_hosts():
    bus, tracker = make_tracker()
    good = []
    tracker.start()

    def boom(h, old, new):
        raise RuntimeError("boom")

    tracker.add_host(make_host(MAC), boom)
    tracker.add_host(make_host(OTHER_MAC, IP_A), lambda h, old, new: good.append(new))

    bus.emit(arp_frame(sender_mac=MAC, sender_ip=IP_B))  # raises inside callback
    bus.emit(arp_frame(sender_mac=OTHER_MAC, sender_ip=IP_C))

    assert good == [IP_C]


def test_remove_host_stops_callbacks():
    bus, tracker = make_tracker()
    calls = []
    host = make_host()
    tracker.start()
    tracker.add_host(host, lambda h, old, new: calls.append(new))
    tracker.remove_host(host)

    bus.emit(arp_frame(sender_ip=IP_B))

    assert calls == []


def test_stop_unsubscribes_and_start_stop_idempotent():
    bus, tracker = make_tracker()
    calls = []
    tracker.start()
    tracker.start()
    assert len(arp_subscriptions(bus)) == 1

    tracker.add_host(make_host(), lambda h, old, new: calls.append(new))
    tracker.stop()
    tracker.stop()
    assert arp_subscriptions(bus) == []

    bus.emit(arp_frame(sender_ip=IP_B))
    assert calls == []

    tracker.start()
    bus.emit(arp_frame(sender_ip=IP_C))
    assert calls == [IP_C]


def test_callback_uses_tracking_record_old_ip_when_host_mutated_elsewhere():
    bus, tracker = make_tracker()
    host = make_host(ip=IP_A)
    calls = []
    tracker.start()
    tracker.add_host(host, lambda h, old, new: calls.append((old, new)))

    # Another component moves the host record without going through the tracker.
    host.add_addresses([HostAddress(4, IP_C)], now=0.0)

    bus.emit(arp_frame(sender_ip=IP_B))

    assert calls == [(IP_A, IP_B)]


def test_start_does_not_create_socket_or_thread():
    import threading

    before = threading.active_count()
    bus, tracker = make_tracker()
    tracker.start()
    assert threading.active_count() == before
    tracker.stop()

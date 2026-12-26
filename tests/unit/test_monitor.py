"""Unit tests for the packet-bus BandwidthMonitor (no root, no sockets)."""

from __future__ import annotations

import ipaddress
import struct

from evillimiter.networking.host import Host
from evillimiter.networking.monitor import BandwidthMonitor
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame, PacketKind
from evillimiter.networking.packet_parser import parse_ethernet, parse_ipv4, parse_ipv6
from evillimiter.networking.policy_model import HostAddress
from tests.fakes import FakePacketBus

LOCAL = "02:00:00:00:00:01"
GW = "02:00:00:00:00:fe"
HOST_MAC = "02:00:00:00:00:10"
HOST_IP = "192.168.1.10"
HOST_IP2 = "192.168.1.20"
PEER = "8.8.8.8"


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def ipv4_packet(src, dst, payload_len=18, *, ihl=5):
    header_len = ihl * 4
    options = b"\x01" * (header_len - 20)
    total = header_len + payload_len
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,
        0,
        total,
        0x1234,
        0,
        64,
        17,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return header + options + b"x" * payload_len


def ipv6_packet(src, dst, payload_len=30):
    header = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        payload_len,
        17,
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + b"y" * payload_len


def ethernet(dst, src, ethertype, payload, *, vlans=(), pad=0):
    mac = lambda text: bytes(int(part, 16) for part in text.split(":"))
    tags = b"".join(struct.pack("!HH", 0x8100, vid) for vid in vlans)
    return (
        mac(dst)
        + mac(src)
        + tags
        + struct.pack("!H", ethertype)
        + payload
        + b"\x00" * pad
    )


def make_frame(raw: bytes) -> PacketFrame:
    eth = parse_ethernet(raw)
    assert eth is not None
    if eth.dst_mac == LOCAL:
        direction = LinkDirection.TO_LOCAL
    elif eth.src_mac == LOCAL:
        direction = LinkDirection.FROM_LOCAL
    else:
        direction = LinkDirection.FOREIGN
    return PacketFrame(
        timestamp=0.0,
        interface="eth0",
        direction=direction,
        wire_len=len(raw),
        ethernet=eth,
        ipv4=parse_ipv4(eth.payload) if eth.ethertype == 0x0800 else None,
        ipv6=parse_ipv6(eth.payload) if eth.ethertype == 0x86DD else None,
    )


def upload_frame(src_ip=HOST_IP, payload_len=100, pad=0, dst_mac=LOCAL, **kw):
    raw = ethernet(
        dst_mac,
        HOST_MAC,
        0x0800,
        ipv4_packet(src_ip, PEER, payload_len, **kw),
        pad=pad,
    )
    return make_frame(raw)


def download_frame(dst_ip=HOST_IP, payload_len=200):
    raw = ethernet(LOCAL, GW, 0x0800, ipv4_packet(PEER, dst_ip, payload_len))
    return make_frame(raw)


def host(*addresses, mac=HOST_MAC):
    addrs = addresses or (HostAddress(4, HOST_IP),)
    return Host(mac, list(addrs))


def totals(snap):
    return (
        snap.upload_total.value,
        snap.download_total.value,
        snap.upload_packets,
        snap.download_packets,
    )


def make_monitor(bus=None, clock=None, interval=1.0):
    bus = bus or FakePacketBus("eth0", local_mac=LOCAL)
    clock = clock or FakeClock()
    monitor = BandwidthMonitor(
        "eth0", bus, local_mac=LOCAL, interval=interval, clock=clock
    )
    monitor.start()
    return monitor, bus, clock


def test_start_subscribes_ip_frames_and_timer_and_stop_cancels():
    monitor, bus, _ = make_monitor()
    kinds = {s.kind for s in bus.subscriptions if s.interval is None}
    assert kinds == {PacketKind.IPV4, PacketKind.IPV6}
    assert any(s.interval == 1.0 for s in bus.subscriptions)
    monitor.stop()
    assert bus.subscriptions == []


def test_upload_counts_ip_total_length_not_ethernet_padding():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(payload_len=100, pad=20))
    snap = monitor.get(h)
    assert snap is not None
    assert totals(snap) == (120, 0, 1, 0)


def test_download_to_host_counts_download():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(download_frame(payload_len=200))
    assert totals(monitor.get(h)) == (0, 220, 0, 1)


def test_foreign_and_from_local_frames_ignored():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    foreign = ethernet(GW, HOST_MAC, 0x0800, ipv4_packet(HOST_IP, PEER))
    from_local = ethernet(GW, LOCAL, 0x0800, ipv4_packet(HOST_IP, PEER))
    bus.emit(make_frame(foreign))
    bus.emit(make_frame(from_local))
    assert totals(monitor.get(h)) == (0, 0, 0, 0)


def test_ipv6_host_counted():
    monitor, bus, _ = make_monitor()
    h = host(HostAddress(6, "fd00::10"))
    monitor.add(h)
    raw = ethernet(LOCAL, HOST_MAC, 0x86DD, ipv6_packet("fd00::10", "2001:db8::1", 30))
    bus.emit(make_frame(raw))
    assert totals(monitor.get(h)) == (70, 0, 1, 0)


def test_vlan_tagged_frame_with_ipv4_options_counted():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    raw = ethernet(
        LOCAL,
        HOST_MAC,
        0x0800,
        ipv4_packet(HOST_IP, PEER, 30, ihl=6),
        vlans=(10, 20),
        pad=8,
    )
    bus.emit(make_frame(raw))
    assert totals(monitor.get(h)) == (54, 0, 1, 0)


def test_get_is_non_destructive():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(payload_len=100))
    first = totals(monitor.get(h))
    second = totals(monitor.get(h))
    assert first == second == (120, 0, 1, 0)


def test_rate_from_timer_delta_without_resetting_totals():
    monitor, bus, clock = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(payload_len=980))  # 1000 bytes on the wire
    clock.now += 1.0
    bus.tick_timers()

    first = monitor.get(h)
    assert first.upload_rate.rate == 8000
    assert first.upload_total.value == 1000
    # Reads during the same interval are stable and do not reset totals.
    assert monitor.get(h).upload_rate.rate == 8000
    assert monitor.get(h).upload_total.value == 1000

    bus.emit(upload_frame(payload_len=480))  # +500 bytes
    clock.now += 1.0
    bus.tick_timers()
    assert monitor.get(h).upload_rate.rate == 4000
    assert monitor.get(h).upload_total.value == 1500


def test_zero_elapsed_timer_keeps_previous_rate():
    monitor, bus, clock = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(payload_len=980))
    clock.now += 1.0
    bus.tick_timers()
    bus.tick_timers()  # same clock reading: no division by zero
    assert monitor.get(h).upload_rate.rate == 8000


def test_remove_drops_snapshot_and_re_add_starts_fresh():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(payload_len=100))
    monitor.remove(h)
    assert monitor.get(h) is None
    bus.emit(upload_frame(payload_len=100))  # no longer counted
    monitor.add(h)
    assert totals(monitor.get(h)) == (0, 0, 0, 0)


def test_replace_addresses_moves_counting_to_new_ip_exactly_once():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    bus.emit(upload_frame(src_ip=HOST_IP, payload_len=80))  # 100 bytes
    h = host(HostAddress(4, HOST_IP2))
    monitor.replace_addresses(
        h, [HostAddress(4, HOST_IP)], [HostAddress(4, HOST_IP2)]
    )
    bus.emit(upload_frame(src_ip=HOST_IP, payload_len=999))  # stale old IP
    bus.emit(upload_frame(src_ip=HOST_IP2, payload_len=30))  # 50 bytes
    assert totals(monitor.get(h)) == (150, 0, 2, 0)


def test_self_host_is_not_mapped():
    monitor, bus, _ = make_monitor()
    me = host(mac=LOCAL)
    monitor.add(me)
    bus.emit(upload_frame(payload_len=100))
    assert monitor.get(me) is None


def test_malformed_frames_ignored_without_exception():
    monitor, bus, _ = make_monitor()
    h = host()
    monitor.add(h)
    truncated = ethernet(LOCAL, HOST_MAC, 0x0800, b"\x45\x00\x00")
    bad_version = ethernet(LOCAL, HOST_MAC, 0x0800, b"\x65" + b"\x00" * 39)
    bus.emit(make_frame(truncated))
    bus.emit(make_frame(bad_version))
    assert totals(monitor.get(h)) == (0, 0, 0, 0)

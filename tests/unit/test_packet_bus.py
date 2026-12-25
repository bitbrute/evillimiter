"""Tests for the unified AF_PACKET packet bus and its fake double."""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
import threading
import time
from collections import deque

import pytest

import evillimiter.networking.packet_bus as packet_bus
from evillimiter.networking.packet_bus import (
    BusStats,
    LinkDirection,
    PacketBus,
    PacketFrame,
    PacketKind,
)
from evillimiter.networking.packet_parser import EthernetFrame
from tests.fakes import FakePacketBus


LOCAL_MAC = "aa:bb:cc:dd:ee:ff"
HOST_MAC = "02:00:00:00:00:01"
PEER_MAC = "02:00:00:00:00:02"


# ---------------------------------------------------------------------------
# Helpers: deterministic fake socket and raw frame builders
# ---------------------------------------------------------------------------


class FakeSocket:
    """Thread-safe fake raw socket with queue + timeout semantics."""

    def __init__(self, *, fail_setsockopt: bool = False) -> None:
        self._cond = threading.Condition()
        self._frames: deque[bytes] = deque()
        self._closed = False
        self._timeout: float | None = 0.05
        self.bind_calls: list[tuple] = []
        self.setsockopt_calls: list[tuple] = []
        self.settimeouts: list[float | None] = []
        self.sent: list[bytes] = []
        self.close_calls = 0
        self.fail_setsockopt = fail_setsockopt

    def queue(self, data: bytes) -> None:
        with self._cond:
            self._frames.append(data)
            self._cond.notify_all()

    def bind(self, addr: tuple) -> None:
        with self._cond:
            self.bind_calls.append(addr)

    def setsockopt(self, level: int, optname: int, value) -> None:
        if isinstance(value, (bytes, bytearray, memoryview)):
            value = bytes(value)
        with self._cond:
            self.setsockopt_calls.append((level, optname, value))
        if self.fail_setsockopt:
            raise OSError(errno.ENOPROTOOPT, "classic BPF not supported")

    def settimeout(self, timeout: float | None) -> None:
        with self._cond:
            self._timeout = timeout
            self.settimeouts.append(timeout)

    def recv_into(self, buf) -> int:
        with self._cond:
            deadline = (
                None
                if self._timeout is None
                else time.monotonic() + self._timeout
            )
            while not self._frames and not self._closed:
                if deadline is None:
                    self._cond.wait()
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout("timed out")
                self._cond.wait(remaining)
            if not self._frames:
                raise OSError(errno.EBADF, "socket closed")
            data = self._frames.popleft()
            buf[: len(data)] = data
            return len(data)

    def send(self, data) -> int:
        with self._cond:
            if self._closed:
                raise OSError(errno.EBADF, "socket closed")
            raw = bytes(data)
            self.sent.append(raw)
            return len(raw)

    def close(self) -> None:
        with self._cond:
            self.close_calls += 1
            self._closed = True
            self._cond.notify_all()


def _mac(value: str) -> bytes:
    return bytes.fromhex(value.replace(":", ""))


def _ip4(value: str) -> bytes:
    return ipaddress.IPv4Address(value).packed


def _ethernet(
    dst_mac: str,
    src_mac: str,
    ethertype: int,
    payload: bytes,
    vlan_ids: tuple[int, ...] = (),
) -> bytes:
    header = _mac(dst_mac) + _mac(src_mac)
    for index, vlan_id in enumerate(vlan_ids):
        tpid = 0x88A8 if (index == 0 and len(vlan_ids) > 1) else 0x8100
        header += struct.pack("!HH", tpid, vlan_id & 0x0FFF)
    header += struct.pack("!H", ethertype)
    return header + payload


def _arp_frame(
    src_mac: str = HOST_MAC,
    dst_mac: str = "ff:ff:ff:ff:ff:ff",
    *,
    eth_src: str | None = None,
    eth_dst: str | None = None,
    op: int = 1,
    sender_ip: str = "192.168.1.50",
    target_ip: str = "192.168.1.1",
    target_mac: str = "00:00:00:00:00:00",
    vlan_ids: tuple[int, ...] = (),
) -> bytes:
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
        + _mac(src_mac)
        + _ip4(sender_ip)
        + _mac(target_mac)
        + _ip4(target_ip)
    )
    return _ethernet(
        eth_dst or dst_mac,
        eth_src or src_mac,
        0x0806,
        arp,
        vlan_ids,
    )


def _ipv4_udp_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    udp_payload: bytes,
    *,
    vlan_ids: tuple[int, ...] = (),
    ip_options: bytes = b"",
    fragment_offset: int = 0,
    more_fragments: bool = False,
) -> bytes:
    assert len(ip_options) % 4 == 0
    udp = struct.pack(
        "!HHHH", src_port, dst_port, 8 + len(udp_payload), 0
    ) + udp_payload
    ihl = 5 + len(ip_options) // 4
    total_length = ihl * 4 + len(udp)
    flags_fragment = (0x2000 if more_fragments else 0) | (
        fragment_offset & 0x1FFF
    )
    ipv4 = (
        struct.pack(
            "!BBHHHBBH4s4s",
            (4 << 4) | ihl,
            0,
            total_length,
            0x1234,
            flags_fragment,
            64,
            17,
            0,
            _ip4(src_ip),
            _ip4(dst_ip),
        )
        + ip_options
        + udp
    )
    return _ethernet(dst_mac, src_mac, 0x0800, ipv4, vlan_ids)


def _dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        encoded = label.encode("ascii")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _dns_response() -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = _dns_name("example.com") + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(
        [93, 184, 216, 34]
    )
    return header + question + answer


def _dns_pointer_loop() -> bytes:
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0)
    return header + b"\xc0\x0c" + struct.pack("!HH", 1, 1)


def _ssdp_search() -> bytes:
    return (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b"MAN: \"ssdp:discover\"\r\n"
        b"ST: urn:dial-multiscreen-org:service:dial:1\r\n"
        b"USN: uuid:test-device\r\n"
        b"SERVER: TestOS/1.0 UPnP/1.1 Test/1.0\r\n"
        b"\r\n"
    )


def _dhcp_payload(*, malformed: bool = False) -> bytes:
    bootp = bytearray(240)
    bootp[0] = 1
    bootp[1] = 1  # htype Ethernet
    bootp[2] = 6  # hlen
    bootp[28:34] = _mac(HOST_MAC)
    bootp[236:240] = b"\x63\x82\x53\x63"
    if malformed:
        # Option 53 claims length 2; valid option must be one byte.
        options = b"\x35\x02\x03\x04\xff"
    else:
        options = b"\x35\x01\x03\x0c\x05host1\x37\x04\x01\x03\x06\x0f\xff"
    return bytes(bootp) + options


def _wait_until(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return bool(predicate())


class FakeClock:
    def __init__(self, value: float) -> None:
        self._value = value
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._value

    def advance(self, delta: float) -> None:
        with self._lock:
            self._value += delta


# ---------------------------------------------------------------------------
# PacketBus behavior
# ---------------------------------------------------------------------------


def test_single_socket_bound_once_send_exact_bytes_and_direction():
    sock = FakeSocket()
    factory_calls = []

    def factory():
        factory_calls.append(1)
        return sock

    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=factory)
    received: list[PacketFrame] = []
    bus.subscribe(PacketKind.ARP, received.append)

    bus.start()
    bus.start()  # idempotent while running

    assert len(factory_calls) == 1
    assert sock.bind_calls == [("eth0", 0)]

    payload = b"\xde\xad\xbe\xef\x00\x01\x02\x03"
    bus.send_frame(payload)
    assert sock.sent == [payload]

    frames = [
        # dst is local -> TO_LOCAL
        _arp_frame(
            eth_src=HOST_MAC,
            eth_dst=LOCAL_MAC,
            op=2,
        ),
        # src is local -> FROM_LOCAL
        _arp_frame(
            eth_src=LOCAL_MAC,
            eth_dst=PEER_MAC,
            op=2,
        ),
        # neither source nor destination is local -> FOREIGN
        _arp_frame(
            eth_src=HOST_MAC,
            eth_dst=PEER_MAC,
            op=2,
        ),
    ]
    for raw in frames:
        sock.queue(raw)

    assert _wait_until(lambda: len(received) == 3)
    assert [f.direction for f in received] == [
        LinkDirection.TO_LOCAL,
        LinkDirection.FROM_LOCAL,
        LinkDirection.FOREIGN,
    ]
    assert all(f.interface == "eth0" for f in received)
    assert [f.wire_len for f in received] == [len(raw) for raw in frames]
    assert all(isinstance(f.ethernet, EthernetFrame) for f in received)
    assert all(f.arp is not None for f in received)

    bus.stop()
    bus.stop()  # idempotent
    assert sock.close_calls == 1
    assert sock.closed if hasattr(sock, "closed") else sock.close_calls == 1


def test_subscription_filtering_by_kind_including_all():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    frames_by_kind: dict[PacketKind, list[PacketFrame]] = {
        kind: [] for kind in PacketKind
    }
    for kind in PacketKind:
        bus.subscribe(kind, frames_by_kind[kind].append)

    arp_raw = _arp_frame(eth_src=HOST_MAC, eth_dst="ff:ff:ff:ff:ff:ff")
    dns_raw = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "192.168.1.53",
        53,
        40000,
        _dns_response(),
    )
    mdns_raw = _ipv4_udp_frame(
        HOST_MAC,
        "ff:ff:ff:ff:ff:ff",
        "192.168.1.10",
        "224.0.0.251",
        5353,
        5353,
        _dns_response(),
    )
    ssdp_raw = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "239.255.255.250",
        1900,
        1900,
        _ssdp_search(),
    )
    # Valid DNS payload on a non-DNS port must not classify as DNS.
    other_udp_raw = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "192.168.1.20",
        1234,
        4321,
        _dns_response(),
    )

    bus.start()
    for raw in (arp_raw, dns_raw, mdns_raw, ssdp_raw, other_udp_raw):
        sock.queue(raw)

    assert _wait_until(lambda: len(frames_by_kind[PacketKind.ALL]) == 5)
    bus.stop()

    assert len(frames_by_kind[PacketKind.ARP]) == 1
    assert frames_by_kind[PacketKind.ARP][0].arp is not None
    assert frames_by_kind[PacketKind.ARP][0].ipv4 is None

    assert len(frames_by_kind[PacketKind.IPV4]) == 4
    assert len(frames_by_kind[PacketKind.IPV6]) == 0

    dns_frames = frames_by_kind[PacketKind.DNS]
    assert len(dns_frames) == 1
    assert dns_frames[0].dns is not None
    assert dns_frames[0].dns.is_response is True
    assert dns_frames[0].dns.answers[0].value == "93.184.216.34"
    assert dns_frames[0].udp is not None
    assert dns_frames[0].udp.src_port == 53

    mdns_frames = frames_by_kind[PacketKind.MDNS]
    assert len(mdns_frames) == 1
    assert mdns_frames[0].dns is not None
    assert mdns_frames[0].udp is not None
    assert mdns_frames[0].udp.dst_port == 5353

    ssdp_frames = frames_by_kind[PacketKind.SSDP]
    assert len(ssdp_frames) == 1
    assert ssdp_frames[0].ssdp is not None
    assert ssdp_frames[0].ssdp.is_response is False
    assert ssdp_frames[0].ssdp.usn == "uuid:test-device"
    assert ssdp_frames[0].ssdp.server == "TestOS/1.0 UPnP/1.1 Test/1.0"

    assert len(frames_by_kind[PacketKind.DHCP]) == 0
    assert len(frames_by_kind[PacketKind.NDP]) == 0
    assert len(frames_by_kind[PacketKind.ALL]) == 5
    assert len(frames_by_kind[PacketKind.DNS]) == 1
    assert len(frames_by_kind[PacketKind.MDNS]) == 1


def test_vlan_and_qinq_frames_parse_and_dispatch():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    arp_frames: list[PacketFrame] = []
    dns_frames: list[PacketFrame] = []
    bus.subscribe(PacketKind.ARP, arp_frames.append)
    bus.subscribe(PacketKind.DNS, dns_frames.append)

    vlan_arp = _arp_frame(
        eth_src=HOST_MAC,
        eth_dst=LOCAL_MAC,
        op=2,
        sender_ip="192.168.1.77",
        vlan_ids=(100,),
    )
    qinq_dns = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "192.168.1.53",
        53,
        40000,
        _dns_response(),
        vlan_ids=(200, 300),
    )

    bus.start()
    sock.queue(vlan_arp)
    sock.queue(qinq_dns)

    assert _wait_until(lambda: len(arp_frames) == 1 and len(dns_frames) == 1)
    bus.stop()

    arp_frame = arp_frames[0]
    assert arp_frame.ethernet.vlan_ids == (100,)
    assert arp_frame.ethernet.ethertype == 0x0806
    assert arp_frame.arp is not None
    assert arp_frame.arp.sender_ip == "192.168.1.77"

    dns_frame = dns_frames[0]
    assert dns_frame.ethernet.vlan_ids == (200, 300)
    assert dns_frame.ethernet.ethertype == 0x0800
    assert dns_frame.ipv4 is not None
    assert dns_frame.dns is not None
    assert dns_frame.dns.answers[0].name == "example.com"


def test_malformed_frames_drop_without_exception_and_count_stats():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    arp_frames: list[PacketFrame] = []
    all_frames: list[PacketFrame] = []
    dns_frames: list[PacketFrame] = []
    dhcp_frames: list[PacketFrame] = []
    bus.subscribe(PacketKind.ARP, arp_frames.append)
    bus.subscribe(PacketKind.ALL, all_frames.append)
    bus.subscribe(PacketKind.DNS, dns_frames.append)
    bus.subscribe(PacketKind.DHCP, dhcp_frames.append)

    malformed = [
        # Truncated Ethernet.
        b"\x01\x02\x03",
        # Truncated IPv4.
        _ethernet(LOCAL_MAC, HOST_MAC, 0x0800, b"\x45\x00"),
        # IPv4 UDP payload truncated so the UDP length field overruns.
        _ipv4_fragment_with_truncated_udp(),
        # DHCP option overflow.
        _ipv4_udp_frame(
            HOST_MAC,
            LOCAL_MAC,
            "0.0.0.0",
            "255.255.255.255",
            68,
            67,
            _dhcp_payload(malformed=True),
        ),
        # DNS compression pointer loop.
        _ipv4_udp_frame(
            HOST_MAC,
            LOCAL_MAC,
            "192.168.1.10",
            "192.168.1.53",
            53,
            40000,
            _dns_pointer_loop(),
        ),
        # Unsupported EtherType (LLDP).
        _ethernet(LOCAL_MAC, HOST_MAC, 0x88CC, b"\x00" * 46),
    ]
    sentinel = _arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2)

    bus.start()
    for raw in malformed:
        sock.queue(raw)
    sock.queue(sentinel)

    assert _wait_until(lambda: len(all_frames) == 1)
    bus.stop()

    assert len(arp_frames) == 1
    assert arp_frames[0].arp is not None
    assert len(dns_frames) == 0
    assert len(dhcp_frames) == 0
    stats = bus.stats
    assert isinstance(stats, BusStats)
    assert stats.received == len(malformed) + 1
    assert stats.dropped == len(malformed)
    assert stats.dispatched == 1
    assert stats.callback_errors == 0


def _ipv4_fragment_with_truncated_udp() -> bytes:
    # An IPv4/UDP frame whose UDP length field overruns the captured payload.
    # parse_udp rejects it, so the bus must drop the malformed frame.
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        28,
        0x1234,
        0,  # not a fragment: UDP must parse
        64,
        17,
        0,
        _ip4("192.168.1.10"),
        _ip4("192.168.1.53"),
    )
    udp = struct.pack("!HHHH", 40000, 53, 100, 0) + b"abc"
    return _ethernet(LOCAL_MAC, HOST_MAC, 0x0800, header + udp)


def test_callback_exception_isolated_and_counted():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    good: list[PacketFrame] = []
    all_seen: list[PacketFrame] = []
    bad_calls: list[PacketFrame] = []

    def bad_callback(frame: PacketFrame) -> None:
        bad_calls.append(frame)
        raise RuntimeError("consumer exploded")

    bus.subscribe(PacketKind.ARP, bad_callback)
    bus.subscribe(PacketKind.ARP, good.append)
    bus.subscribe(PacketKind.ALL, all_seen.append)

    bus.start()
    sock.queue(_arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2))
    sock.queue(_arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2))

    assert _wait_until(lambda: len(all_seen) == 2)
    assert len(good) == 2
    assert len(bad_calls) == 2

    # Loop still alive after exceptions.
    sock.queue(_arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2))
    assert _wait_until(lambda: len(good) == 3)
    bus.stop()

    assert len(all_seen) == 3
    assert bus.stats.callback_errors == 3
    assert bus.stats.dispatched == 3
    assert bus.stats.dropped == 0


def test_timer_fires_on_fake_clock_and_cancel_stops_it(monkeypatch):
    clock = FakeClock(100.0)
    monkeypatch.setattr(packet_bus, "_monotonic", clock)

    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    fired: list[float] = []
    errors: list[float] = []

    def on_timer() -> None:
        fired.append(clock())

    def bad_timer() -> None:
        errors.append(clock())
        raise RuntimeError("timer exploded")

    timer = bus.add_timer(1.0, on_timer)
    bad = bus.add_timer(1.0, bad_timer)
    bus.start()

    time.sleep(0.12)
    assert fired == []
    clock.advance(0.5)
    time.sleep(0.12)
    assert fired == []

    clock.advance(0.51)
    assert _wait_until(lambda: len(fired) == 1, timeout=1.5)
    assert len(errors) == 1
    assert bus.stats.callback_errors == 1

    clock.advance(1.0)
    assert _wait_until(lambda: len(fired) == 2, timeout=1.5)
    assert len(errors) == 2
    assert bus.stats.callback_errors == 2

    timer.cancel()
    bad.cancel()
    clock.advance(5.0)
    time.sleep(0.12)
    assert len(fired) == 2
    assert len(errors) == 2
    assert timer.active is False
    bus.stop()


def test_bpf_attach_uses_setsockopt_and_can_be_disabled():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    bus.start()
    bus.stop()

    assert len(sock.setsockopt_calls) == 1
    level, optname, value = sock.setsockopt_calls[0]
    assert level == socket.SOL_SOCKET
    assert optname == getattr(socket, "SO_ATTACH_FILTER", 26)
    assert isinstance(value, bytes)
    assert len(value) > 0

    sock2 = FakeSocket()
    bus2 = PacketBus(
        "eth0",
        local_mac=LOCAL_MAC,
        socket_factory=lambda: sock2,
        filter_bpf=False,
    )
    bus2.start()
    bus2.stop()
    assert sock2.setsockopt_calls == []


def test_bpf_setsockopt_failure_falls_back_and_stop_idempotent():
    sock = FakeSocket(fail_setsockopt=True)
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    received: list[PacketFrame] = []
    subscription = bus.subscribe(PacketKind.ARP, received.append)

    bus.start()
    assert len(sock.setsockopt_calls) == 1
    sock.queue(_arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2))

    assert _wait_until(lambda: len(received) == 1)
    # User-space classification still parses after BPF failure.
    assert received[0].arp is not None

    bus.stop()
    bus.stop()
    subscription.cancel()  # cancelling after stop is harmless

    assert sock.close_calls == 1
    assert sock._closed is True
    assert bus.stats.received == 1
    assert bus.stats.dropped == 0


def test_ipv6_and_ndp_classification():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    ipv6_frames: list[PacketFrame] = []
    ndp_frames: list[PacketFrame] = []
    bus.subscribe(PacketKind.IPV6, ipv6_frames.append)
    bus.subscribe(PacketKind.NDP, ndp_frames.append)

    # Ethernet + IPv6 + ICMPv6 Router Advertisement with SLLA option.
    src_ip = ipaddress.IPv6Address("fe80::2").packed
    dst_ip = ipaddress.IPv6Address("ff02::1").packed
    slla = bytes([1, 1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02])
    ra = (
        struct.pack("!BBHBBHII", 134, 0, 0, 255, 0, 1800, 0, 0)
        + slla
    )  # 16-byte RA fixed body + SLLA option
    payload = (
        struct.pack("!IHBB", (6 << 28), len(ra), 58, 255)
        + src_ip
        + dst_ip
        + ra
    )
    raw = _ethernet("33:33:00:00:00:01", PEER_MAC, 0x86DD, payload)

    bus.start()
    sock.queue(raw)

    assert _wait_until(lambda: len(ipv6_frames) == 1 and len(ndp_frames) == 1)
    bus.stop()

    frame = ndp_frames[0]
    assert frame.ipv6 is not None
    assert frame.ndp is not None
    assert frame.ndp.kind == "ra"
    assert frame.ndp.src_mac == PEER_MAC
    assert frame.ndp.src_ip == "fe80::2"
    assert frame.ndp.router_lifetime == 1800

    # A malformed IPv6 packet is dropped without callbacks.
    bad_sock = FakeSocket()
    bad_bus = PacketBus(
        "eth0", local_mac=LOCAL_MAC, socket_factory=lambda: bad_sock
    )
    received: list[PacketFrame] = []
    bad_bus.subscribe(PacketKind.ALL, received.append)
    bad_bus.start()
    bad_sock.queue(_ethernet(LOCAL_MAC, HOST_MAC, 0x86DD, b"\x60\x00"))
    bad_sock.queue(_arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2))
    assert _wait_until(lambda: len(received) == 1)
    bad_bus.stop()
    assert bad_bus.stats.dropped == 1
    assert bad_bus.stats.dispatched == 1


def test_ipv4_options_fragments_and_malformed_ndp():
    sock = FakeSocket()
    bus = PacketBus("eth0", local_mac=LOCAL_MAC, socket_factory=lambda: sock)
    ipv4_frames: list[PacketFrame] = []
    dns_frames: list[PacketFrame] = []
    bus.subscribe(PacketKind.IPV4, ipv4_frames.append)
    bus.subscribe(PacketKind.DNS, dns_frames.append)

    options_dns = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "192.168.1.53",
        53,
        40000,
        _dns_response(),
        ip_options=b"\x01\x01\x01\x01",
    )
    first_fragment = _ipv4_udp_frame(
        HOST_MAC,
        LOCAL_MAC,
        "192.168.1.10",
        "192.168.1.53",
        53,
        40000,
        _dns_response(),
        more_fragments=True,
    )

    bus.start()
    sock.queue(options_dns)
    sock.queue(first_fragment)
    assert _wait_until(lambda: len(ipv4_frames) == 2)
    bus.stop()

    assert len(dns_frames) == 1
    assert dns_frames[0].dns is not None
    assert dns_frames[0].ipv4 is not None
    assert dns_frames[0].ipv4.header_length == 24
    assert ipv4_frames[1].ipv4 is not None
    assert ipv4_frames[1].ipv4.fragment_offset == 0
    assert ipv4_frames[1].udp is None
    assert ipv4_frames[1].dns is None

    # IPv6 fragment header: deliver the IPv6 frame but never app-parse it.
    frag_sock = FakeSocket()
    frag_bus = PacketBus(
        "eth0", local_mac=LOCAL_MAC, socket_factory=lambda: frag_sock
    )
    ipv6_frames: list[PacketFrame] = []
    mdns_frames: list[PacketFrame] = []
    frag_bus.subscribe(PacketKind.IPV6, ipv6_frames.append)
    frag_bus.subscribe(PacketKind.MDNS, mdns_frames.append)
    src_ip = ipaddress.IPv6Address("fe80::2").packed
    dst_ip = ipaddress.IPv6Address("ff02::1").packed
    embedded = struct.pack("!HHHH", 5353, 5353, 16, 0) + _dns_response()
    fragment_header = struct.pack("!BBHI", 17, 0, 0x0001, 0x12345678)
    ipv6_payload = fragment_header + embedded
    ipv6_header = (
        struct.pack("!IHBB", (6 << 28), len(ipv6_payload), 44, 255)
        + src_ip
        + dst_ip
    )
    frag_raw = _ethernet(
        "33:33:00:00:00:01", HOST_MAC, 0x86DD, ipv6_header + ipv6_payload
    )
    frag_bus.start()
    frag_sock.queue(frag_raw)
    assert _wait_until(lambda: len(ipv6_frames) == 1)
    frag_bus.stop()
    assert mdns_frames == []
    assert ipv6_frames[0].ipv6 is not None
    assert ipv6_frames[0].ipv6.is_fragment is True
    assert ipv6_frames[0].udp is None
    assert ipv6_frames[0].dns is None

    # Malformed NDP RA option (zero-length option) is dropped, not fatal.
    ndp_sock = FakeSocket()
    ndp_bus = PacketBus(
        "eth0", local_mac=LOCAL_MAC, socket_factory=lambda: ndp_sock
    )
    ndp_frames: list[PacketFrame] = []
    all_frames: list[PacketFrame] = []
    ndp_bus.subscribe(PacketKind.NDP, ndp_frames.append)
    ndp_bus.subscribe(PacketKind.ALL, all_frames.append)
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 255, 0, 1800, 0, 0) + b"\x01\x00"
    ipv6_ra = (
        struct.pack("!IHBB", (6 << 28), len(ra), 58, 255)
        + src_ip
        + dst_ip
        + ra
    )
    malformed_ndp = _ethernet(
        "33:33:00:00:00:01", HOST_MAC, 0x86DD, ipv6_ra
    )
    sentinel = _arp_frame(eth_src=HOST_MAC, eth_dst=LOCAL_MAC, op=2)
    ndp_bus.start()
    ndp_sock.queue(malformed_ndp)
    ndp_sock.queue(sentinel)
    assert _wait_until(lambda: len(all_frames) == 1)
    ndp_bus.stop()
    assert ndp_frames == []
    assert ndp_bus.stats.dropped == 1
    assert ndp_bus.stats.dispatched == 1


# ---------------------------------------------------------------------------
# FakePacketBus behavior
# ---------------------------------------------------------------------------


def _simple_frame(
    *,
    arp=None,
    ipv4=None,
    ipv6=None,
    udp=None,
    dhcp=None,
    dns=None,
    ssdp=None,
    ndp=None,
) -> PacketFrame:
    ethernet = EthernetFrame(
        src_mac=HOST_MAC,
        dst_mac=LOCAL_MAC,
        ethertype=0x0806 if arp is not None else 0x0800,
        vlan_ids=(),
        payload=b"",
        wire_len=60,
    )
    return PacketFrame(
        timestamp=1.0,
        interface="eth0",
        direction=LinkDirection.TO_LOCAL,
        wire_len=60,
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


def test_fake_packet_bus_subscriptions_emit_timers_and_sent():
    bus = FakePacketBus()
    arp_seen: list[PacketFrame] = []
    all_seen: list[PacketFrame] = []
    timers: list[int] = []

    arp_sub = bus.subscribe(PacketKind.ARP, arp_seen.append)
    bus.subscribe(PacketKind.ALL, all_seen.append)
    bus.add_timer(1.0, lambda: timers.append(1))

    assert len(bus.subscriptions) == 3

    from evillimiter.networking.packet_parser import ArpMessage

    arp_frame = _simple_frame(
        arp=ArpMessage(
            op=2,
            sender_mac=HOST_MAC,
            sender_ip="192.168.1.10",
            target_mac=LOCAL_MAC,
            target_ip="192.168.1.1",
        )
    )
    other_frame = _simple_frame()

    bus.emit(arp_frame)
    assert arp_seen == [arp_frame]
    assert all_seen == [arp_frame]

    bus.emit(other_frame)
    assert arp_seen == [arp_frame]
    assert all_seen == [arp_frame, other_frame]

    bus.tick_timers()
    assert timers == [1]

    arp_sub.cancel()
    assert len(bus.subscriptions) == 2
    bus.emit(arp_frame)
    assert len(arp_seen) == 1
    assert len(all_seen) == 3

    bus.send_frame(b"\x01\x02\x03\x04")
    assert bus.sent == [b"\x01\x02\x03\x04"]


def test_fake_packet_bus_isolates_callback_exceptions():
    bus = FakePacketBus()
    seen: list[PacketFrame] = []

    def blow_up(frame: PacketFrame) -> None:
        raise RuntimeError("bad subscriber")

    bus.subscribe(PacketKind.ALL, blow_up)
    bus.subscribe(PacketKind.ALL, seen.append)
    frame = _simple_frame()

    bus.emit(frame)

    assert seen == [frame]
    assert bus.stats.callback_errors == 1

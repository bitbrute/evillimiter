"""Task 16: IPv6 discovery integration in HostScanner (no root, fake bus)."""

from __future__ import annotations

import struct

import netifaces

from evillimiter.networking import utils
from evillimiter.networking.app_parsers import NdpMessage
from evillimiter.networking.errors import CommandResult
from evillimiter.networking.host import HostObservation
from evillimiter.networking.host_registry import HostRegistry, HostUpdateKind
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame
from evillimiter.networking.packet_parser import (
    ArpMessage,
    EthernetFrame,
    IPv6Packet,
    ip_int,
    parse_arp,
    parse_ethernet,
    parse_ipv6,
)
from evillimiter.networking.policy_model import HostAddress
from evillimiter.networking.raw_socket_utils import icmpv6_checksum
from evillimiter.networking import scan as scan_module
from evillimiter.networking.scan import ICMPV6_ECHO_ID
from evillimiter.networking.scan import HostScanner, ScanOptions, ScanProfile
from tests.fakes import FakeCommandRunner, FakePacketBus

LOCAL_MAC = "00:11:22:33:44:55"
GATEWAY_IP = "10.0.0.1"
GATEWAY_MAC = "00:aa:bb:cc:dd:01"
ATTACKER_IP = "10.0.0.2"
IFACE = "eth0"
LOCAL_LL = "fe80::2"
GATEWAY_LL = "fe80::1"
IPV6_ETHERTYPE = 0x86DD
ARP_ETHERTYPE = 0x0806
ICMPV6 = 58


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.on_sleep = None

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep(self)


def _eth(src_mac: str, ethertype: int, wire_len: int) -> EthernetFrame:
    return EthernetFrame(
        src_mac=src_mac,
        dst_mac=LOCAL_MAC,
        ethertype=ethertype,
        vlan_ids=(),
        payload=b"",
        wire_len=wire_len,
    )


def _with_checksum(src: str, dst: str, icmp: bytes) -> bytes:
    body = bytearray(icmp)
    body[2:4] = b"\x00\x00"
    body[2:4] = struct.pack(">H", icmpv6_checksum(src, dst, bytes(body)))
    return bytes(body)


def _echo_reply_frame(mac: str, src_ip: str, icmp_req_id: int, seq: int) -> PacketFrame:
    icmp = _with_checksum(
        src_ip,
        LOCAL_LL,
        struct.pack(">BBHHH", 129, 0, 0, icmp_req_id, seq) + b"evl",
    )
    ip6 = IPv6Packet(
        src_ip=src_ip,
        dst_ip=LOCAL_LL,
        next_header=ICMPV6,
        payload_length=len(icmp),
        payload=icmp,
        src_ip_int=ip_int(src_ip),
        dst_ip_int=ip_int(LOCAL_LL),
    )
    return PacketFrame(
        timestamp=0.0,
        interface=IFACE,
        direction=LinkDirection.TO_LOCAL,
        wire_len=14 + 40 + len(icmp),
        ethernet=_eth(mac, IPV6_ETHERTYPE, 14 + 40 + len(icmp)),
        ipv6=ip6,
    )


def _na_frame(mac: str, target: str) -> PacketFrame:
    return PacketFrame(
        timestamp=0.0,
        interface=IFACE,
        direction=LinkDirection.TO_LOCAL,
        wire_len=86,
        ethernet=_eth(mac, IPV6_ETHERTYPE, 86),
        ndp=NdpMessage(kind="na", src_mac=mac, src_ip=target, target_ip=target),
    )


def _arp_reply_frame(mac: str, ip: str) -> PacketFrame:
    return PacketFrame(
        timestamp=0.0,
        interface=IFACE,
        direction=LinkDirection.TO_LOCAL,
        wire_len=42,
        ethernet=_eth(mac, ARP_ETHERTYPE, 42),
        arp=ArpMessage(
            op=2,
            sender_mac=mac,
            sender_ip=ip,
            target_mac=LOCAL_MAC,
            target_ip=ATTACKER_IP,
        ),
    )


class IPv6Bus(FakePacketBus):
    """Answers ARP requests (``arp_replies``) and ICMPv6 Echo Requests (``v6_replies``)."""

    def __init__(self, arp_replies=None, v6_replies=None) -> None:
        super().__init__(IFACE, local_mac=LOCAL_MAC)
        self.arp_replies = dict(arp_replies or {})
        self.v6_replies = dict(v6_replies or {})

    def send_frame(self, raw: bytes) -> None:
        super().send_frame(raw)
        eth = parse_ethernet(raw)
        if eth is None:
            return
        if eth.ethertype == ARP_ETHERTYPE:
            arp = parse_arp(eth.payload)
            if arp is not None and arp.op == 1 and arp.target_ip in self.arp_replies:
                self.emit(_arp_reply_frame(self.arp_replies[arp.target_ip], arp.target_ip))
            return
        if eth.ethertype != IPV6_ETHERTYPE:
            return
        ip6 = parse_ipv6(eth.payload)
        if ip6 is None or ip6.next_header != ICMPV6 or ip6.payload[:1] != b"\x80":
            return
        ident, seq = struct.unpack(">HH", ip6.payload[4:8])
        if ip6.dst_ip == "ff02::1":
            for ip in self.v6_replies:
                self.emit(_echo_reply_frame(self.v6_replies[ip], ip, ident, seq))
        elif ip6.dst_ip in self.v6_replies:
            self.emit(_echo_reply_frame(self.v6_replies[ip6.dst_ip], ip6.dst_ip, ident, seq))


def _echo_requests(bus):
    out = []
    for raw in bus.sent:
        eth = parse_ethernet(raw)
        if eth is None or eth.ethertype != IPV6_ETHERTYPE:
            continue
        ip6 = parse_ipv6(eth.payload)
        if ip6 is not None and ip6.next_header == ICMPV6 and ip6.payload[:1] == b"\x80":
            out.append((eth, ip6))
    return out


def _make(bus, *, ipv6_source=lambda: LOCAL_LL, gateway_ipv6=GATEWAY_LL,
          registry=None, clock=None):
    clock = clock or FakeClock()
    registry = registry or HostRegistry(clock=clock)
    scanner = HostScanner(
        IFACE,
        GATEWAY_IP,
        ATTACKER_IP,
        LOCAL_MAC,
        bus,
        FakeCommandRunner(),
        registry,
        clock=clock,
        sleep=clock.sleep,
        ipv6_source=ipv6_source,
        gateway_ipv6=gateway_ipv6,
    )
    return scanner, registry, clock


V4_SCAN = ScanOptions(iprange="10.0.0.0/29", include_ipv6=True, fingerprint=False)


def test_no_link_local_source_skips_active_ipv6_with_reason():
    bus = IPv6Bus(v6_replies={"fe80::aa": "aa:00:00:00:00:77"})
    scanner, _, _ = _make(bus, ipv6_source=lambda: None)
    result = scanner.scan(V4_SCAN)
    assert _echo_requests(bus) == []
    assert result.stats.ipv6_probed == 0
    assert "link-local" in (result.stats.ipv6_skipped_reason or "")


def test_multicast_echo_has_scope_mac_and_valid_checksum():
    bus = IPv6Bus()
    scanner, _, _ = _make(bus)
    scanner.scan(V4_SCAN)
    requests = _echo_requests(bus)
    assert requests
    eth, ip6 = requests[0]
    assert ip6.src_ip == LOCAL_LL and ip6.dst_ip == "ff02::1"
    assert eth.dst_mac == "33:33:00:00:00:01"
    assert eth.src_mac == LOCAL_MAC
    assert icmpv6_checksum(ip6.src_ip, ip6.dst_ip, ip6.payload) == 0


def test_echo_reply_from_mac_attaches_ipv6_to_host():
    bus = IPv6Bus(v6_replies={"fe80::aa": "aa:00:00:00:00:77"})
    scanner, registry, _ = _make(bus)
    result = scanner.scan(V4_SCAN)
    host = registry.get_by_mac("aa:00:00:00:00:77")
    assert host is not None
    assert [a.address for a in host.ipv6_addresses] == ["fe80::aa"]
    assert "aa:00:00:00:00:77" in [h.mac for h in result.hosts]


def test_unicast_retry_to_discovered_link_local_address():
    bus = IPv6Bus(v6_replies={"fe80::aa": "aa:00:00:00:00:77"})
    scanner, _, _ = _make(bus)
    scanner.scan(V4_SCAN)
    unicast = [(e, p) for e, p in _echo_requests(bus) if p.dst_ip == "fe80::aa"]
    assert unicast
    assert unicast[0][0].dst_mac == "aa:00:00:00:00:77"
    assert unicast[0][1].src_ip == LOCAL_LL


def test_stealth_and_passive_send_no_ipv6_multicast():
    bus = IPv6Bus(arp_replies={"10.0.0.3": "aa:00:00:00:00:03"},
                  v6_replies={"fe80::aa": "aa:00:00:00:00:77"})
    scanner, _, _ = _make(bus)
    scanner.scan(ScanOptions(iprange="10.0.0.0/29", profile=ScanProfile.STEALTH,
                             include_ipv6=True, fingerprint=False))
    scanner.scan(ScanOptions(profile=ScanProfile.PASSIVE, include_ipv6=True,
                             passive_duration=0.1))
    assert _echo_requests(bus) == []


def test_include_ipv6_default_false_sends_no_ipv6():
    bus = IPv6Bus(v6_replies={"fe80::aa": "aa:00:00:00:00:77"})
    scanner, registry, _ = _make(bus)
    scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    assert _echo_requests(bus) == []
    assert registry.get_by_mac("aa:00:00:00:00:77") is None


def test_passive_na_attaches_ipv6_with_last_seen_and_ignores_gateway():
    bus = FakePacketBus(IFACE, local_mac=LOCAL_MAC)
    scanner, registry, clock = _make(bus)
    clock.on_sleep = lambda _c: (
        bus.emit(_na_frame("aa:00:00:00:00:55", "fe80::5")),
        bus.emit(_na_frame(GATEWAY_MAC, GATEWAY_LL)),
    )
    scanner.scan(ScanOptions(profile=ScanProfile.PASSIVE, include_ipv6=True,
                             passive_duration=0.1))
    host = registry.get_by_mac("aa:00:00:00:00:55")
    assert host is not None
    assert [a.address for a in host.ipv6_addresses] == ["fe80::5"]
    assert host.address_last_seen(HostAddress(6, "fe80::5")) is not None
    assert registry.get_by_mac(GATEWAY_MAC) is None


def test_gateway_link_local_echo_reply_is_never_reported():
    bus = IPv6Bus(v6_replies={GATEWAY_LL: GATEWAY_MAC})
    scanner, registry, _ = _make(bus)
    result = scanner.scan(V4_SCAN)
    assert all(h.mac != GATEWAY_MAC for h in result.hosts)
    assert registry.get_by_mac(GATEWAY_MAC) is None


def test_ipv4_then_ipv6_hosts_deterministic_order_without_valueerror():
    bus = IPv6Bus(
        arp_replies={"10.0.0.3": "aa:00:00:00:00:03"},
        v6_replies={"fe80::aa": "aa:00:00:00:00:77"},
    )
    scanner, _, _ = _make(bus)
    result = scanner.scan(V4_SCAN)
    assert [h.mac for h in result.hosts] == ["aa:00:00:00:00:03", "aa:00:00:00:00:77"]


def test_privacy_address_churn_emits_addresses_and_prunes_old():
    clock = FakeClock()
    registry = HostRegistry(clock=clock)
    registry.observe(
        HostObservation(
            mac="aa:00:00:00:00:99",
            addresses=(HostAddress(6, "fe80::1111"),),
            observed_at=1000.0,
        )
    )
    bus = FakePacketBus(IFACE, local_mac=LOCAL_MAC)
    scanner, _, _ = _make(bus, registry=registry, clock=clock)
    clock.now = 2000.0
    clock.on_sleep = lambda _c: bus.emit(_na_frame("aa:00:00:00:00:99", "fe80::2222"))
    scanner.scan(ScanOptions(profile=ScanProfile.PASSIVE, include_ipv6=True,
                             passive_duration=0.1))
    host = registry.get_by_mac("aa:00:00:00:00:99")
    assert {a.address for a in host.ipv6_addresses} == {"fe80::1111", "fe80::2222"}
    updates = registry.prune_addresses(clock.now, ttl=60)
    assert any(u.kind is HostUpdateKind.ADDRESSES for u in updates)
    assert [a.address for a in host.ipv6_addresses] == ["fe80::2222"]


def test_resolve_gateway_link_local_parses_exact_route_output():
    runner = FakeCommandRunner()
    runner.queue(CommandResult(0, "default via fe80::1 dev eth0 proto ra metric 1024\n", ""))
    assert utils.resolve_gateway_link_local_ipv6(IFACE, runner) == GATEWAY_LL
    call = runner.calls[0]
    assert call.argv == ("ip", "-6", "route", "show", "default", "dev", IFACE)
    assert call.root is False and call.input_text is None


def test_resolve_gateway_link_local_invalid_or_missing_returns_none_without_shell():
    cases = [
        CommandResult(1, "", "RTNETLINK answers"),
        CommandResult(0, "", ""),
        CommandResult(0, "default via fe80::1; rm -rf /\n", ""),
        CommandResult(0, "default via 2001:db8::1 dev eth0 proto ra\n", ""),
    ]
    for case in cases:
        runner = FakeCommandRunner()
        runner.queue(case)
        assert utils.resolve_gateway_link_local_ipv6(IFACE, runner) is None
        for call in runner.calls:
            assert call.argv[0] == "ip"
            assert "sh" not in call.argv and "-c" not in call.argv


def test_interface_link_local_picks_fe80_and_ignores_missing_interface(monkeypatch):
    fake = {
        netifaces.AF_INET6: [
            {"addr": "2001:db8::2"},
            {"addr": "fe80::2%eth0"},
        ]
    }
    monkeypatch.setattr(netifaces, "ifaddresses", lambda _iface: fake)
    assert utils.get_interface_link_local_ipv6(IFACE) == "fe80::2"

    def missing(_iface):
        raise ValueError("You must specify a valid interface name.")

    monkeypatch.setattr(netifaces, "ifaddresses", missing)
    assert utils.get_interface_link_local_ipv6(IFACE) is None


def _forged_reply_frame(mac: str, src_ip: str, good_checksum: bool) -> PacketFrame:
    good = _echo_reply_frame(mac, src_ip, ICMPV6_ECHO_ID, 1)
    if good_checksum:
        return good
    body = bytearray(good.ipv6.payload)
    body[2:4] = b"\x12\x34"  # wrong checksum
    ip6 = IPv6Packet(
        src_ip=src_ip,
        dst_ip=LOCAL_LL,
        next_header=ICMPV6,
        payload_length=len(body),
        payload=bytes(body),
        src_ip_int=ip_int(src_ip),
        dst_ip_int=ip_int(LOCAL_LL),
    )
    return PacketFrame(
        timestamp=0.0,
        interface=IFACE,
        direction=LinkDirection.TO_LOCAL,
        wire_len=good.wire_len,
        ethernet=good.ethernet,
        ipv6=ip6,
    )


def test_echo_reply_with_bad_checksum_is_not_recorded():
    bus = FakePacketBus(IFACE, local_mac=LOCAL_MAC)
    scanner, registry, _ = _make(bus)
    scanner._v6_local = LOCAL_LL
    scanner._v6_gateway = GATEWAY_LL
    state = scan_module._ScanState()
    handler = scanner._make_echo_handler(state)
    handler(_forged_reply_frame("aa:00:00:00:00:66", "fe80::bad", good_checksum=False))
    assert registry.get_by_mac("aa:00:00:00:00:66") is None
    assert state.ipv6 == {}
    handler(_forged_reply_frame("aa:00:00:00:00:66", "fe80::bad", good_checksum=True))
    assert registry.get_by_mac("aa:00:00:00:00:66") is not None


def test_registry_observe_error_is_logged(caplog):
    class BrokenRegistry(HostRegistry):
        def observe(self, obs):
            raise ValueError("boom")

    bus = FakePacketBus(IFACE, local_mac=LOCAL_MAC)
    scanner, _, _ = _make(bus, registry=BrokenRegistry(clock=FakeClock()))
    scanner._v6_local = LOCAL_LL
    scanner._v6_gateway = GATEWAY_LL
    with caplog.at_level("WARNING", logger="evillimiter.networking.scan"):
        scanner._record_ipv6(scan_module._ScanState(), "aa:00:00:00:00:55", "fe80::5", 1.0)
    assert any("boom" in r.getMessage() or r.exc_info for r in caplog.records)

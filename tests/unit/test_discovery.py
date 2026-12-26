"""Tests for the passive DiscoveryEngine (no sockets, no kernel commands)."""

from __future__ import annotations

import hashlib
import logging
import socket
import subprocess
import threading
import time

import pytest

from evillimiter.networking.app_parsers import (
    DhcpMessage,
    DnsMessage,
    DnsRecord,
    NdpMessage,
    SsdpMessage,
)
from evillimiter.networking.discovery import DiscoveryEngine
from evillimiter.networking.host import HostUpdateKind, NameSource
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame, PacketKind
from evillimiter.networking.packet_parser import (
    ArpMessage,
    EthernetFrame,
    IPv4Packet,
    IPv6Packet,
)

ATTACKER_MAC = "02:00:00:00:00:01"
GW_MAC = "02:00:00:00:00:fe"
HOST_MAC = "02:00:00:00:00:0a"
OTHER_MAC = "02:00:00:00:00:0b"


class FakeSubscription:
    def __init__(self, bus, kind, callback):
        self.bus = bus
        self.kind = kind
        self.callback = callback
        self.cancelled = False

    def cancel(self):
        if not self.cancelled:
            self.cancelled = True
            self.bus.subscriptions.remove(self)


class FakePacketBus:
    def __init__(self, local_mac=ATTACKER_MAC, subscribe_delay=0.0):
        self.local_mac = local_mac
        self.subscribe_delay = subscribe_delay
        self.subscriptions: list[FakeSubscription] = []
        self._lock = threading.Lock()

    def subscribe(self, kind, callback):
        if self.subscribe_delay:
            time.sleep(self.subscribe_delay)  # widen race windows in tests
        sub = FakeSubscription(self, kind, callback)
        with self._lock:
            self.subscriptions.append(sub)
        return sub

    def deliver(self, kind: PacketKind, frame: PacketFrame) -> None:
        for sub in list(self.subscriptions):
            if sub.kind is kind:
                sub.callback(frame)


def _frame(src_mac, *, arp=None, ipv4=None, ipv6=None, dhcp=None, dns=None,
           ssdp=None, ndp=None) -> PacketFrame:
    eth = EthernetFrame(
        src_mac=src_mac, dst_mac="ff:ff:ff:ff:ff:ff", ethertype=0x0800,
        vlan_ids=(), payload=b"", wire_len=64,
    )
    return PacketFrame(
        timestamp=0.0, interface="eth0", direction=LinkDirection.FOREIGN,
        wire_len=64, ethernet=eth, arp=arp, ipv4=ipv4, ipv6=ipv6,
        dhcp=dhcp, dns=dns, ssdp=ssdp, ndp=ndp,
    )


def _ipv4(src: str) -> IPv4Packet:
    return IPv4Packet(src_ip=src, dst_ip="255.255.255.255", protocol=17, ttl=64,
                      total_length=28, header_length=20, payload=b"",
                      src_ip_int=0, dst_ip_int=0)


def _ipv6(src: str) -> IPv6Packet:
    return IPv6Packet(src_ip=src, dst_ip="ff02::1", next_header=58, payload_length=0,
                      payload=b"", src_ip_int=0, dst_ip_int=0)


def _arp(mac, ip):
    return ArpMessage(op=1, sender_mac=mac, sender_ip=ip,
                      target_mac="00:00:00:00:00:00", target_ip="192.168.1.1")


def _mdns(*records) -> DnsMessage:
    return DnsMessage(txid=0, is_response=True, questions=(), answers=tuple(records))


@pytest.fixture
def setup():
    bus = FakePacketBus()
    registry = HostRegistry(clock=lambda: 100.0)
    engine = DiscoveryEngine(bus, registry)
    engine.start()
    return bus, registry, engine


def test_arp_creates_sender_not_target(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    host = registry.get_by_mac(HOST_MAC)
    assert host is not None
    assert [a.address for a in host.addresses] == ["192.168.1.10"]
    assert registry.get_by_address("192.168.1.1") is None


def test_arp_with_sender_mac_not_matching_ethernet_source_is_ignored(setup):
    bus, registry, _ = setup
    # Forged ARP: Ethernet source is the attacker, sender claims a victim's IP.
    bus.deliver(PacketKind.ARP, _frame(ATTACKER_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    assert registry.get_by_mac(HOST_MAC) is None
    assert registry.get_by_address("192.168.1.10") is None


def test_duplicate_arp_is_updated_not_new(setup):
    bus, registry, _ = setup
    seen = []
    registry.add_listener(lambda u: seen.append(u.kind))
    frame = _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10"))
    bus.deliver(PacketKind.ARP, frame)
    bus.deliver(PacketKind.ARP, frame)
    assert seen.count(HostUpdateKind.NEW) == 1
    assert seen[-1] is HostUpdateKind.UPDATED


def test_arp_ignores_zero_and_multicast_senders(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame("00:00:00:00:00:00", arp=_arp("00:00:00:00:00:00", "192.168.1.10")))
    bus.deliver(PacketKind.ARP, _frame("01:00:5e:00:00:01", arp=_arp("01:00:5e:00:00:01", "192.168.1.11")))
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "0.0.0.0")))
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "224.0.0.251")))
    assert registry.snapshot() == ()


def test_attacker_frames_are_ignored(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame(ATTACKER_MAC, arp=_arp(ATTACKER_MAC, "192.168.1.5")))
    assert registry.get_by_mac(ATTACKER_MAC) is None


def test_dhcp_creates_host_by_chaddr_with_fingerprint(setup):
    bus, registry, _ = setup
    msg = DhcpMessage(client_mac=HOST_MAC, message_type=1, hostname="laptop",
                      option_55=(1, 3, 6, 15), max_message_size=1500,
                      vendor_class="MSFT 5.0", client_id_hash="abc")
    bus.deliver(PacketKind.DHCP, _frame(HOST_MAC, dhcp=msg))
    host = registry.get_by_mac(HOST_MAC)
    assert host.name == "laptop"
    assert host.name_source is NameSource.DHCP
    fp = host.fingerprint
    assert fp.dhcp_option_55 == (1, 3, 6, 15)
    assert fp.dhcp_hash == hashlib.sha256(bytes((1, 3, 6, 15))).hexdigest()
    assert fp.dhcp_max_message_size == 1500
    assert fp.dhcp_vendor_class == "MSFT 5.0"
    assert fp.dhcp_client_id_hash == "abc"


def test_dhcp_updates_existing_host_by_chaddr(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    msg = DhcpMessage(client_mac=HOST_MAC, message_type=3, hostname="phone",
                      option_55=(), max_message_size=None,
                      vendor_class=None, client_id_hash=None)
    bus.deliver(PacketKind.DHCP, _frame(HOST_MAC, dhcp=msg))
    host = registry.get_by_mac(HOST_MAC)
    assert host.name == "phone"
    assert [a.address for a in host.addresses] == ["192.168.1.10"]
    assert len(registry.snapshot()) == 1


def test_mdns_attaches_name_addresses_and_services(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    msg = _mdns(
        DnsRecord(name="_ipp._tcp.local", rtype=12, ttl=120,
                  value="Printer._ipp._tcp.local"),
        DnsRecord(name="Printer._ipp._tcp.local", rtype=33, ttl=120,
                  value=(0, 0, 631, "printer.local")),
        DnsRecord(name="printer.local", rtype=1, ttl=120, value="192.168.1.10"),
        DnsRecord(name="Printer._ipp._tcp.local", rtype=16, ttl=120, value=("txt",)),
    )
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, ipv4=_ipv4("192.168.1.10"), dns=msg))
    # AAAA is only accepted from the host's own IPv6 source.
    v6 = _mdns(DnsRecord(name="printer.local", rtype=28, ttl=120, value="2001:db8::10"))
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, ipv6=_ipv6("2001:db8::10"), dns=v6))
    host = registry.get_by_mac(HOST_MAC)
    assert host.name == "printer"
    assert host.name_source is NameSource.MDNS
    assert host.fingerprint.mdns_services == ("_ipp._tcp.local",)
    addrs = {a.address for a in host.addresses}
    assert addrs == {"192.168.1.10", "2001:db8::10"}


def test_mdns_creates_unknown_host_only_for_self_announced_address(setup):
    bus, registry, _ = setup
    own = _mdns(DnsRecord(name="tv.local", rtype=1, ttl=120, value="192.168.1.30"))
    bus.deliver(PacketKind.MDNS, _frame(OTHER_MAC, ipv4=_ipv4("192.168.1.30"), dns=own))
    host = registry.get_by_mac(OTHER_MAC)
    assert host is not None
    assert [a.address for a in host.addresses] == ["192.168.1.30"]


def test_mdns_forged_address_for_other_ip_is_not_claimed(setup):
    bus, registry, _ = setup
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    # Attacker sends mDNS A record claiming the victim's IP from its own IP.
    forged = _mdns(DnsRecord(name="victim.local", rtype=1, ttl=120, value="192.168.1.10"))
    bus.deliver(PacketKind.MDNS, _frame(OTHER_MAC, ipv4=_ipv4("192.168.1.99"), dns=forged))
    assert registry.get_by_mac(OTHER_MAC) is None
    assert [a.address for a in registry.get_by_mac(HOST_MAC).addresses] == ["192.168.1.10"]


def test_mdns_txt_record_contributes_service(setup):
    bus, registry, _ = setup
    msg = _mdns(DnsRecord(name="Printer._ipp._tcp.local", rtype=16, ttl=120,
                          value=("txt=1", "ty=Laser")))
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, dns=msg))
    host = registry.get_by_mac(HOST_MAC)
    assert host is not None
    assert host.fingerprint.mdns_services == ("_ipp._tcp.local",)


def test_mdns_srv_instance_with_dots_keeps_service(setup):
    bus, registry, _ = setup
    msg = _mdns(DnsRecord(name="Living.Room._ipp._tcp.local", rtype=33, ttl=120,
                          value=(0, 0, 631, "printer.local")))
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, dns=msg))
    host = registry.get_by_mac(HOST_MAC)
    assert host.fingerprint.mdns_services == ("_ipp._tcp.local",)


def test_mdns_aaaa_dropped_when_ipv6_disabled():
    bus = FakePacketBus()
    registry = HostRegistry(clock=lambda: 100.0)
    DiscoveryEngine(bus, registry, include_ipv6=False).start()
    msg = _mdns(DnsRecord(name="p.local", rtype=28, ttl=120, value="2001:db8::10"))
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, ipv6=_ipv6("2001:db8::10"), dns=msg))
    assert registry.snapshot() == ()


def test_ssdp_updates_source_without_name_or_network(setup, monkeypatch):
    bus, registry, _ = setup

    def forbidden(*_args, **_kwargs):
        raise AssertionError("discovery must not touch the network or spawn processes")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    ssdp = SsdpMessage(is_response=True, location="http://192.168.1.40/desc.xml",
                       server="Linux UPnP/1.0 Vendor/1", usn="uuid:x")
    bus.deliver(PacketKind.SSDP, _frame(HOST_MAC, ipv4=_ipv4("192.168.1.40"), ssdp=ssdp))
    host = registry.get_by_mac(HOST_MAC)
    assert [a.address for a in host.addresses] == ["192.168.1.40"]
    assert host.name is None
    assert host.fingerprint is None


def test_ndp_na_attaches_ipv6_to_mac(setup):
    bus, registry, _ = setup
    na = NdpMessage(kind="na", src_mac=HOST_MAC, src_ip="fe80::10",
                    target_ip="2001:db8::10")
    bus.deliver(PacketKind.NDP, _frame(HOST_MAC, ipv6=_ipv6("fe80::10"), ndp=na))
    host = registry.get_by_mac(HOST_MAC)
    assert {a.address for a in host.addresses} == {"2001:db8::10"}


def test_ndp_ns_attaches_source_ipv6(setup):
    bus, registry, _ = setup
    ns = NdpMessage(kind="ns", src_mac=HOST_MAC, src_ip="2001:db8::10",
                    target_ip="fe80::1")
    bus.deliver(PacketKind.NDP, _frame(HOST_MAC, ipv6=_ipv6("2001:db8::10"), ndp=ns))
    assert {a.address for a in registry.get_by_mac(HOST_MAC).addresses} == {"2001:db8::10"}


def test_ndp_ns_with_unspecified_source_is_ignored(setup):
    bus, registry, _ = setup
    ns = NdpMessage(kind="ns", src_mac=HOST_MAC, src_ip="::", target_ip="fe80::10")
    bus.deliver(PacketKind.NDP, _frame(HOST_MAC, ipv6=_ipv6("::"), ndp=ns))
    assert registry.snapshot() == ()


def test_include_ipv6_false_drops_ipv6():
    bus = FakePacketBus()
    registry = HostRegistry(clock=lambda: 100.0)
    DiscoveryEngine(bus, registry, include_ipv6=False).start()
    na = NdpMessage(kind="na", src_mac=HOST_MAC, src_ip="fe80::10",
                    target_ip="2001:db8::10")
    bus.deliver(PacketKind.NDP, _frame(HOST_MAC, ipv6=_ipv6("fe80::10"), ndp=na))
    assert registry.snapshot() == ()


def test_router_advertisement_learns_gateway_and_ignores_it(setup):
    bus, registry, engine = setup
    ra = NdpMessage(kind="ra", src_mac=GW_MAC, src_ip="fe80::1",
                    target_ip=None, router_lifetime=1800)
    bus.deliver(PacketKind.NDP, _frame(GW_MAC, ipv6=_ipv6("fe80::1"), ndp=ra))
    assert engine.gateway_link_local == "fe80::1"
    assert registry.get_by_mac(GW_MAC) is None
    # gateway address must not be attached through another frame either
    bus.deliver(PacketKind.ARP, _frame(GW_MAC, arp=_arp(GW_MAC, "192.168.1.1")))
    assert registry.get_by_mac(GW_MAC) is None


def test_zero_lifetime_ra_is_not_gateway(setup):
    bus, registry, engine = setup
    ra = NdpMessage(kind="ra", src_mac=OTHER_MAC, src_ip="fe80::22",
                    target_ip=None, router_lifetime=0)
    bus.deliver(PacketKind.NDP, _frame(OTHER_MAC, ipv6=_ipv6("fe80::22"), ndp=ra))
    assert engine.gateway_link_local is None


def test_malformed_content_is_dropped_without_raising(setup):
    bus, registry, _ = setup
    bad_dns = _mdns(DnsRecord(name="x.local", rtype=33, ttl=1, value=None))
    bad_dhcp = DhcpMessage(client_mac="zz:zz:zz:zz:zz:zz", message_type=1,
                           hostname="h", option_55=(1,), max_message_size=None,
                           vendor_class=None, client_id_hash=None)
    bad_na = NdpMessage(kind="na", src_mac=HOST_MAC, src_ip="fe80::10",
                        target_ip="bogus")
    bad_arp = _arp(HOST_MAC, "not-an-ip")
    bus.deliver(PacketKind.MDNS, _frame(HOST_MAC, dns=bad_dns))
    bus.deliver(PacketKind.DHCP, _frame(HOST_MAC, dhcp=bad_dhcp))
    bus.deliver(PacketKind.NDP, _frame(HOST_MAC, ipv6=_ipv6("fe80::10"), ndp=bad_na))
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=bad_arp))
    assert registry.snapshot() == ()


def test_registry_exception_is_isolated_in_handle(setup, monkeypatch, caplog):
    bus, registry, engine = setup

    def boom(_obs):
        raise RuntimeError("registry failed")

    monkeypatch.setattr(registry, "observe", boom)
    frame = _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10"))
    with caplog.at_level(logging.WARNING, logger="evillimiter.networking.discovery"):
        engine._handle(frame)  # must not raise
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_start_is_idempotent_under_concurrency():
    bus = FakePacketBus(subscribe_delay=0.01)
    engine = DiscoveryEngine(bus, HostRegistry(clock=lambda: 100.0))
    threads = [threading.Thread(target=engine.start) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(bus.subscriptions) == 5
    engine.stop()
    assert bus.subscriptions == []


def test_stop_unsubscribes_all_and_registry_stops_updating(setup):
    bus, registry, engine = setup
    assert len(bus.subscriptions) == 5
    engine.stop()
    assert bus.subscriptions == []
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    assert registry.get_by_mac(HOST_MAC) is None


def test_passive_subscriptions_survive_idle_registry():
    now = [100.0]
    bus = FakePacketBus()
    registry = HostRegistry(clock=lambda: now[0])
    engine = DiscoveryEngine(bus, registry)
    engine.start()
    # Zero hosts, then a long idle with sweeps: no stop, subscriptions live.
    for _ in range(3):
        now[0] += 10_000.0
        registry.sweep_states(now[0])
    assert len(bus.subscriptions) == 5
    assert all(not sub.cancelled for sub in bus.subscriptions)
    bus.deliver(PacketKind.ARP, _frame(HOST_MAC, arp=_arp(HOST_MAC, "192.168.1.10")))
    assert registry.get_by_mac(HOST_MAC) is not None

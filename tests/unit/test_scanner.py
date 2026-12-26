from __future__ import annotations

import json
import threading

import pytest

from evillimiter.networking import scan as scan_module
from evillimiter.networking.errors import CommandResult, ScanError
from evillimiter.networking.host import Host, HostObservation, NameSource
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame
from evillimiter.networking.packet_parser import (
    ArpMessage,
    EthernetFrame,
    parse_arp,
    parse_ethernet,
)
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.scan import (
    HostScanner,
    ScanOptions,
    ScanProfile,
    ScanResult,
    render_scan_json,
)
from tests.fakes import FakeCommandRunner, FakePacketBus

LOCAL_MAC = "00:11:22:33:44:55"
GATEWAY_IP = "10.0.0.1"
GATEWAY_MAC = "00:aa:bb:cc:dd:01"
ATTACKER_IP = "10.0.0.2"
IFACE = "eth0"


class FakeClock:
    """Deterministic clock: sleep() advances time without blocking."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []
        self.on_sleep = None

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep(self)


class ReplyingBus(FakePacketBus):
    """Bus that answers ARP requests for IPs in ``replies`` synchronously."""

    def __init__(self, replies: dict[str, str] | None = None) -> None:
        super().__init__(IFACE, local_mac=LOCAL_MAC)
        self.replies = dict(replies or {})
        self.arp_targets: list[str] = []
        self.sends_at_first_send: list[tuple[str, ...]] = []

    def send_frame(self, raw: bytes) -> None:
        if not self.sent:
            self.sends_at_first_send.append(
                tuple(sub.kind.value for sub in self.subscriptions if sub.kind)
            )
        super().send_frame(raw)
        eth = parse_ethernet(raw)
        arp = parse_arp(eth.payload) if eth else None
        if arp is None or arp.op != 1:
            return
        self.arp_targets.append(arp.target_ip)
        mac = self.replies.get(arp.target_ip)
        if mac is not None:
            self.emit(arp_frame(mac, arp.target_ip))


def arp_frame(mac: str, ip: str, op: int = 2) -> PacketFrame:
    eth = EthernetFrame(
        src_mac=mac,
        dst_mac=LOCAL_MAC,
        ethertype=0x0806,
        vlan_ids=(),
        payload=b"",
        wire_len=42,
    )
    arp = ArpMessage(
        op=op,
        sender_mac=mac,
        sender_ip=ip,
        target_mac=LOCAL_MAC,
        target_ip=ATTACKER_IP,
    )
    return PacketFrame(
        timestamp=0.0,
        interface=IFACE,
        direction=LinkDirection.TO_LOCAL,
        wire_len=42,
        ethernet=eth,
        arp=arp,
    )


class RecordingEnricher:
    def __init__(self) -> None:
        self.netbios_calls = 0

    def probe_netbios(self, hosts, timeout: float = 1.0, cancel=None) -> None:
        self.netbios_calls += 1


def make_scanner(bus, runner=None, registry=None, clock=None, enricher=None):
    clock = clock or FakeClock()
    registry = registry or HostRegistry(clock=clock)
    scanner = HostScanner(
        IFACE,
        GATEWAY_IP,
        ATTACKER_IP,
        LOCAL_MAC,
        bus,
        runner or FakeCommandRunner(),
        registry,
        enricher=enricher,
        clock=clock,
        sleep=clock.sleep,
    )
    return scanner, registry, clock


def sent_arp_requests(bus):
    out = []
    for raw in bus.sent:
        eth = parse_ethernet(raw)
        arp = parse_arp(eth.payload)
        if arp is not None and arp.op == 1:
            out.append(arp)
    return out


def test_arp_source_ip_is_attacker_ip_and_no_shell_or_sniff():
    bus = ReplyingBus()
    scanner, _, _ = make_scanner(bus)
    scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    requests = sent_arp_requests(bus)
    assert requests
    assert all(req.sender_ip == ATTACKER_IP for req in requests)
    assert all(req.sender_mac == LOCAL_MAC for req in requests)
    source = open(scan_module.__file__, encoding="utf-8").read()
    assert "popen" not in source
    assert "sniff(" not in source
    assert "shell=True" not in source


def test_gateway_and_attacker_never_probed():
    bus = ReplyingBus()
    scanner, _, _ = make_scanner(bus)
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    targets = {req.target_ip for req in sent_arp_requests(bus)}
    assert GATEWAY_IP not in targets
    assert ATTACKER_IP not in targets
    # /29 has 6 hosts; gateway .1 and attacker .2 excluded -> 4 candidates
    assert result.stats.candidates == 4
    assert targets == {"10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"}


def test_neighbor_cache_seeded_from_ip_neigh_valid_lines_only():
    runner = FakeCommandRunner()
    runner.queue(
        CommandResult(
            0,
            "10.0.0.7 lladdr aa:bb:cc:00:00:07 REACHABLE\n"
            "10.0.0.8 lladdr zz:bad REACHABLE\n"
            "10.0.0.9 FAILED\n"
            "10.0.0.10 lladdr aa:bb:cc:00:00:10 FAILED\n",
            "",
        )
    )
    bus = ReplyingBus()
    scanner, registry, _ = make_scanner(bus, runner=runner)
    scanner.scan(ScanOptions(iprange="10.0.0.0/29"))
    assert registry.get_by_mac("aa:bb:cc:00:00:07") is not None
    assert registry.get_by_mac("aa:bb:cc:00:00:10") is None
    assert any(call.argv[:2] == ("ip", "neigh") for call in runner.calls)


def test_balanced_sweep_one_request_per_candidate_with_5ms_pacing():
    replies = {"10.0.0.3": "aa:00:00:00:00:03", "10.0.0.5": "aa:00:00:00:00:05"}
    bus = ReplyingBus(replies)
    clock = FakeClock()
    scanner, _, _ = make_scanner(bus, clock=clock)
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    targets = [req.target_ip for req in sent_arp_requests(bus)]
    first_pass = targets[:4]
    assert first_pass == ["10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]
    # 4 first-pass sends + 4 retry sends each paced at 5 ms
    assert clock.sleeps.count(0.005) == 8
    assert result.stats.candidates == 4
    assert result.stats.probed == 4
    assert result.stats.answered == 2
    # answered addresses are never retried; only .4 and .6 are retried
    assert sorted(targets[4:]) == ["10.0.0.4", "10.0.0.4", "10.0.0.6", "10.0.0.6"]
    assert result.stats.retries == 4
    assert {h.primary_ip for h in result.hosts} == set(replies)


def test_all_answered_finishes_without_retry_wait():
    replies = {f"10.0.0.{i}": f"aa:00:00:00:00:{i:02x}" for i in range(3, 7)}
    bus = ReplyingBus(replies)
    clock = FakeClock()
    scanner, _, _ = make_scanner(bus, clock=clock)
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    assert result.stats.answered == 4
    assert result.stats.retries == 0
    assert 0.5 not in clock.sleeps


def test_unanswered_retry_max_two_at_500ms():
    bus = ReplyingBus({})
    clock = FakeClock()
    scanner, _, _ = make_scanner(bus, clock=clock)
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    assert result.stats.candidates == 4
    assert result.stats.answered == 0
    assert result.stats.retries == 2 * 4
    assert len(sent_arp_requests(bus)) == 4 + 2 * 4
    assert sum(clock.sleeps) >= 2 * 0.5


def test_stealth_jitter_no_enrichment_and_shuffled_order():
    replies = {f"10.0.0.{i}": f"aa:00:00:00:00:{i:02x}" for i in range(3, 40, 2)}
    bus = ReplyingBus(replies)
    clock = FakeClock()
    enricher = RecordingEnricher()
    scanner, _, _ = make_scanner(bus, clock=clock, enricher=enricher)
    scanner.scan(
        ScanOptions(
            iprange="10.0.0.0/24",
            profile=ScanProfile.STEALTH,
            fingerprint=True,
            max_hosts=4096,
        )
    )
    targets = [req.target_ip for req in sent_arp_requests(bus)]
    jitter = [s for s in clock.sleeps if 0.015 <= s <= 0.060]
    assert len(jitter) >= len(targets)
    assert 0.005 not in clock.sleeps  # balanced pacing never used in stealth
    targets = [req.target_ip for req in sent_arp_requests(bus)]
    assert targets != sorted(targets, key=lambda ip: tuple(map(int, ip.split("."))))
    assert enricher.netbios_calls == 0
    # /24 minus gateway/attacker = 252 unique candidates; retries repeat only pending ones
    assert len(set(targets)) == 252
    assert GATEWAY_IP not in targets and ATTACKER_IP not in targets
    # Stealth sends only unicast/broadcast ARP: no multicast, no active fetch.
    for raw in bus.sent:
        eth = parse_ethernet(raw)
        assert eth.ethertype == 0x0806


def test_passive_sends_nothing_and_waits_duration_returning_observed():
    bus = ReplyingBus()
    clock = FakeClock()
    scanner, registry, _ = make_scanner(bus, clock=clock)
    fired = {"done": False}

    def inject(c):
        if not fired["done"] and c.now >= 1002.0:
            fired["done"] = True
            bus.emit(arp_frame("aa:00:00:00:00:77", "10.0.0.77"))

    clock.on_sleep = inject
    result = scanner.scan(
        ScanOptions(profile=ScanProfile.PASSIVE, passive_duration=5.0)
    )
    assert bus.sent == []
    assert sum(clock.sleeps) >= 5.0 - 1e-6
    assert {h.mac for h in result.hosts} == {"aa:00:00:00:00:77"}
    assert result.stats.passive_discovered == 1
    assert result.stats.probed == 0


def test_max_hosts_rejects_large_range_and_accepts_slash24():
    bus = ReplyingBus()
    scanner, _, _ = make_scanner(bus)
    with pytest.raises(ScanError):
        scanner.scan(ScanOptions(iprange="10.0.0.0/16"))
    assert bus.sent == []
    scanner.scan(ScanOptions(iprange="10.0.0.0/24", fingerprint=False))
    assert len(sent_arp_requests(bus)) >= 254


def test_invalid_range_raises_scan_error():
    scanner, _, _ = make_scanner(ReplyingBus())
    with pytest.raises(ScanError):
        scanner.scan(ScanOptions(iprange="not-a-range"))


def test_cancel_stops_within_one_probe():
    bus = ReplyingBus()
    clock = FakeClock()
    scanner, _, _ = make_scanner(bus, clock=clock)
    cancel = threading.Event()

    def progress(done, total):
        cancel.set()

    result = scanner.scan(
        ScanOptions(iprange="10.0.0.0/24", fingerprint=False),
        cancel=cancel,
        progress=progress,
    )
    assert result.stats.cancelled is True
    assert len(sent_arp_requests(bus)) <= 2


def test_progress_called_at_most_10hz():
    bus = ReplyingBus()
    clock = FakeClock()
    scanner, _, _ = make_scanner(bus, clock=clock)
    calls: list[tuple[int, int]] = []
    start = clock.now
    scanner.scan(
        ScanOptions(iprange="10.0.0.0/24", fingerprint=False),
        progress=lambda done, total: calls.append((done, total)),
    )
    elapsed = clock.now - start
    assert len(calls) <= int(elapsed * 10) + 2
    assert calls[-1][0] == calls[-1][1]


def test_listener_subscribed_before_first_probe_send():
    bus = ReplyingBus()
    scanner, _, _ = make_scanner(bus)
    scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    assert bus.sends_at_first_send
    assert "arp" in bus.sends_at_first_send[0]


def test_stats_reset_each_scan_and_policy_preserved_no_gone():
    replies = {"10.0.0.3": "aa:00:00:00:00:03"}
    bus = ReplyingBus(replies)
    scanner, registry, clock = make_scanner(bus)
    first = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    host = registry.get_by_mac("aa:00:00:00:00:03")
    host.set_policy(
        Direction.OUTGOING,
        PolicySpec(kind=PolicyKind.BLOCK),
    )
    second = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    assert second.stats.probed == first.stats.probed == 4
    assert second.stats.retries == first.stats.retries == 6
    assert second.stats.answered == first.stats.answered == 1
    host_after = registry.get_by_mac("aa:00:00:00:00:03")
    assert host_after is host
    assert host_after.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    assert host_after.state.value == "active"


def test_background_start_stop_idempotent():
    bus = ReplyingBus()
    scanner, registry, _ = make_scanner(bus)
    scanner.start_background()
    scanner.start_background()
    assert len([s for s in bus.subscriptions if s.active]) == 1
    bus.emit(arp_frame("aa:00:00:00:00:99", "10.0.0.99"))
    assert registry.get_by_mac("aa:00:00:00:00:99") is not None
    scanner.stop_background()
    scanner.stop_background()
    assert [s for s in bus.subscriptions if s.active] == []


def test_probe_host_unicast_reply_and_timeout():
    replies_bus = ReplyingBus({"10.0.0.5": "aa:00:00:00:00:05"})
    scanner, _, _ = make_scanner(replies_bus)
    host = Host("aa:00:00:00:00:05", [HostAddress(4, "10.0.0.5")])
    assert scanner.probe_host(host, timeout=0.05) is True
    req = sent_arp_requests(replies_bus)[-1]
    assert req.target_ip == "10.0.0.5"
    silent = ReplyingBus({})
    scanner2, _, _ = make_scanner(silent)
    host2 = Host("aa:00:00:00:00:06", [HostAddress(4, "10.0.0.6")])
    assert scanner2.probe_host(host2, timeout=0.05) is False
    gw = Host(GATEWAY_MAC, [HostAddress(4, GATEWAY_IP)])
    assert scanner2.probe_host(gw, timeout=0.05) is False


def test_render_scan_json_schema_and_ipv6_only_host():
    replies = {"10.0.0.3": "aa:00:00:00:00:03"}
    bus = ReplyingBus(replies)
    scanner, registry, _ = make_scanner(bus)
    registry.observe(
        HostObservation(
            mac="aa:00:00:00:00:44",
            addresses=(HostAddress(6, "fe80::44"),),
            name="v6box",
            name_source=NameSource.MDNS,
        )
    )
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", fingerprint=False))
    v6_host = registry.get_by_mac("aa:00:00:00:00:44")
    assert v6_host is not None
    result = ScanResult(hosts=result.hosts + (v6_host,), stats=result.stats)
    payload = render_scan_json(result, IFACE, GATEWAY_IP)
    text = json.dumps(payload)
    assert payload["schema_version"] == 1
    assert payload["interface"] == IFACE
    assert payload["gateway_ip"] == GATEWAY_IP
    keys = {"mac", "ipv4", "ipv6", "name", "name_source", "vendor", "state",
            "randomized_mac", "policy"}
    for entry in payload["hosts"]:
        assert keys <= set(entry)
    v6 = [h for h in payload["hosts"] if h["mac"] == "aa:00:00:00:00:44"]
    assert v6 and v6[0]["ipv4"] == [] and v6[0]["ipv6"] == ["fe80::44"]
    assert set(payload["stats"]) >= {"candidates", "probed", "answered", "retries"}
    assert "\x1b[" not in text


def test_gateway_and_attacker_arp_never_reach_registry():
    bus = ReplyingBus()
    scanner, registry, _ = make_scanner(bus)
    seen_ips: list[str] = []
    original = registry.observe

    def spy(obs):
        seen_ips.extend(a.address for a in obs.addresses)
        return original(obs)

    registry.observe = spy
    scanner.start_background()
    bus.emit(arp_frame("00:aa:bb:cc:dd:01", GATEWAY_IP))
    bus.emit(arp_frame("00:aa:bb:cc:dd:02", ATTACKER_IP))
    bus.emit(arp_frame("aa:00:00:00:00:10", "10.0.0.10"))
    assert GATEWAY_IP not in seen_ips
    assert ATTACKER_IP not in seen_ips
    assert seen_ips == ["10.0.0.10"]
    assert registry.get_by_mac("00:aa:bb:cc:dd:01") is None


def test_include_ipv6_defaults_false_and_true_no_longer_raises():
    assert ScanOptions().include_ipv6 is False
    bus = ReplyingBus()
    scanner, _, _ = make_scanner(bus)
    result = scanner.scan(ScanOptions(iprange="10.0.0.0/29", include_ipv6=True,
                                      fingerprint=False))
    assert result.stats.candidates > 0


def test_netbios_probe_skipped_when_cancelled():
    replies = {"10.0.0.3": "aa:00:00:00:00:03"}
    bus = ReplyingBus(replies)
    enricher = RecordingEnricher()
    scanner, _, _ = make_scanner(bus, enricher=enricher)
    cancel = threading.Event()
    cancel.set()
    result = scanner.scan(
        ScanOptions(iprange="10.0.0.0/29", fingerprint=True), cancel=cancel
    )
    assert result.stats.cancelled is True
    assert enricher.netbios_calls == 0

def test_cancel_passed_into_netbios_probe():
    """Scanner must forward its cancel event to enricher.probe_netbios."""
    replies = {"10.0.0.3": "aa:00:00:00:00:03"}
    bus = ReplyingBus(replies)

    cancel = threading.Event()
    seen = []

    class CancelRecordingEnricher(RecordingEnricher):
        def probe_netbios(self, hosts, timeout=1.0, cancel=None):
            seen.append(cancel)
            super().probe_netbios(hosts, timeout=timeout, cancel=cancel)

    scanner, _, _ = make_scanner(bus, enricher=CancelRecordingEnricher())
    result = scanner.scan(
        ScanOptions(iprange="10.0.0.0/29", fingerprint=True), cancel=cancel
    )
    assert seen, "probe_netbios was never called"
    for event in seen:
        assert event is cancel, "scanner must pass its cancel event to probe_netbios"

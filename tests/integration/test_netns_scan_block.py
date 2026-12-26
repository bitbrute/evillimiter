"""Integration tests: scanner, directional blocking, shaping, spoof cleanup.

All tests skip cleanly when the environment lacks root / netns / tools
(``netns_harness.skip_reason()``); with root they exercise the real kernel.

Victim traffic only crosses the attacker (FORWARD chain) while ARP/NDP
spoofing redirects it, so every blocking test runs with the spoofer up.
"""
from __future__ import annotations

import time
from typing import List

import pytest

from evillimiter.networking.firewall import MembershipChange, make_firewall_backend
from evillimiter.networking.host import Host, HostObservation
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import PacketBus
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    LimitProfile,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.scan import HostScanner, ScanOptions
from evillimiter.networking.spoof import ARPSpoofer
from evillimiter.networking.utils import BitRate

from .netns_harness import (
    ATTACKER_IP,
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    GATEWAY_V6,
    VICTIM_IP,
    VICTIM_MAC,
    VICTIM_V6,
    NetnsHarness,
    skip_reason,
)

pytestmark = pytest.mark.integration

BLOCK = PolicySpec(PolicyKind.BLOCK)
UDP_PORT = 9100


@pytest.fixture()
def net() -> NetnsHarness:
    reason = skip_reason()
    if reason is not None:
        pytest.skip(reason)
    harness = NetnsHarness()
    harness.__enter__()
    try:
        yield harness
    finally:
        harness.__exit__(None, None, None)


def _seed_victim(registry: HostRegistry, v4: str = VICTIM_IP, v6: str = VICTIM_V6) -> Host:
    addresses: List[HostAddress] = [HostAddress(4, v4)]
    if v6 is not None:
        addresses.append(HostAddress(6, v6))
    registry.observe(HostObservation(
        mac=VICTIM_MAC, addresses=tuple(addresses), observed_at=time.time(),
    ))
    return registry.get_by_mac(VICTIM_MAC)


def _spoofer(net: NetnsHarness, *, with_v6: bool = True) -> ARPSpoofer:
    fwd = net.forwarding
    orig_v6 = fwd.read_ipv6()
    return ARPSpoofer(
        "evlbr", GATEWAY_IP, net.mac("gateway"), local_mac=ATTACKER_MAC,
        gateway_ipv6=GATEWAY_V6 if with_v6 else None,
        local_ipv6=net.link_local("attacker") if with_v6 else None,
        enable_ipv6_forwarding=lambda: fwd.write_ipv6(1),
        restore_ipv6_forwarding=lambda: fwd.write_ipv6(orig_v6),
        socket_factory=net.raw_socket,
    )


def _mc(set_name: str, address: str, add: bool = True) -> MembershipChange:
    return MembershipChange(set_name, address, add)


def _settled(ok: bool, settle: float = 0.2) -> bool:
    """Give a kernel rule/neigh transition a moment before judging ``ok``."""
    time.sleep(settle)
    return ok


# -- 1. ARP scan -------------------------------------------------------------


def test_arp_scan_discovers_victim(net: NetnsHarness) -> None:
    """Active ARP sweep on the attacker bridge finds the victim, skips gateway/self."""
    att = net.runner("attacker")
    bus = PacketBus("evlbr", local_mac=ATTACKER_MAC, socket_factory=net.raw_socket)
    bus.start()
    registry = HostRegistry(clock=time.time)
    scanner = HostScanner(
        "evlbr", GATEWAY_IP, ATTACKER_IP, ATTACKER_MAC,
        bus, att, registry, clock=time.time,
    )
    try:
        result = scanner.scan(ScanOptions(
            iprange="10.77.0.0/24", fingerprint=False, include_ipv6=False,
        ))
    finally:
        bus.stop()

    assert result.stats.probed > 0, "no ARP probes were sent"
    by_mac = {host.mac: host for host in result.hosts}
    assert VICTIM_MAC in by_mac, f"victim MAC not discovered: {sorted(by_mac)}"
    assert VICTIM_IP in [a.address for a in by_mac[VICTIM_MAC].addresses]
    leaked = {a.address for h in result.hosts for a in h.addresses}
    assert GATEWAY_IP not in leaked, "gateway must never be a scan candidate"
    assert ATTACKER_IP not in leaked, "attacker's own IP must not be a scan candidate"


# -- 2. Directional blocking --------------------------------------------------


def _limiter(net: NetnsHarness):
    from evillimiter.networking.limit import Limiter
    limiter = Limiter("evlbr", net.runner("attacker"))
    limiter.preflight()
    return limiter


def test_directional_block(net: NetnsHarness) -> None:
    """OUTGOING / INCOMING / BOTH block only the matching direction; free restores.

    Drives the real Limiter. One-way UDP probes victim<->gateway observe each
    direction separately; the spoofer keeps victim traffic on the attacker.
    """
    fwd = net.forwarding
    orig_v4, orig_v6 = fwd.read_ipv4(), fwd.read_ipv6()
    spoofer = _spoofer(net)
    spoofer.start()
    limiter = _limiter(net)
    att = net.runner("attacker")
    fw = make_firewall_backend(att)
    victim = _seed_victim(HostRegistry(clock=time.time))
    try:
        spoofer.add(victim)
        time.sleep(0.5)

        def v2g() -> bool:
            return net.udp_delivered("victim", "gateway", UDP_PORT)

        def g2v() -> bool:
            return net.udp_delivered("gateway", "victim", UDP_PORT)

        assert v2g(), "victim->gateway baseline failed (ARP spoof not working?)"
        assert g2v(), "gateway->victim baseline failed"
        out4 = fw.set_name(Direction.OUTGOING, 4)
        in4 = fw.set_name(Direction.INCOMING, 4)

        # OUTGOING: victim-originated traffic stops; downloads keep working.
        limiter.apply(victim, Direction.OUTGOING, BLOCK)
        assert VICTIM_IP in net.ipset_members("attacker", out4)
        assert _settled(not v2g()), "OUTGOING block did not stop victim-originated traffic"
        assert _settled(g2v()), "OUTGOING-only block must leave gateway->victim working"
        limiter.clear(victim, Direction.OUTGOING)

        # INCOMING: downloads stop; uploads keep working.
        limiter.apply(victim, Direction.INCOMING, BLOCK)
        assert VICTIM_IP in net.ipset_members("attacker", in4)
        assert _settled(v2g()), "INCOMING-only block must leave victim-originated working"
        assert _settled(not g2v()), "INCOMING block did not stop gateway->victim traffic"
        limiter.clear(victim, Direction.INCOMING)

        # BOTH: neither direction works.
        limiter.apply(victim, Direction.BOTH, BLOCK)
        assert _settled(not v2g() and not g2v()), "BOTH block leaked traffic"

        # Shared-IP refcount: a second MAC on the same IP holds the member
        # until both policies are cleared.
        other = Host("02:aa:bb:cc:dd:ef", addresses=[HostAddress(4, VICTIM_IP)])
        limiter.apply(other, Direction.OUTGOING, BLOCK)
        limiter.clear(victim, Direction.BOTH)
        assert VICTIM_IP in net.ipset_members("attacker", out4), (
            "shared IP removed while another host still references it")
        limiter.clear(other, Direction.OUTGOING)
        assert VICTIM_IP not in net.ipset_members("attacker", out4)

        # free restores connectivity and empties the v4 sets.
        assert _settled(v2g() and g2v()), "free did not restore connectivity"
        assert net.ipset_members("attacker", out4) == set()
        assert net.ipset_members("attacker", in4) == set()
    finally:
        spoofer.stop()
        limiter.cleanup()
        assert fwd.read_ipv4() == orig_v4 and fwd.read_ipv6() == orig_v6


# -- 3. IPv6 NDP --------------------------------------------------------------


def test_ipv6_ndp_directional_block(net: NetnsHarness) -> None:
    """NDP/RA mitigation path: v6 sets blocked both directions, teardown restores.

    Missing gateway/local link-local must leave ``ipv6_mitm_available()`` False.
    """
    fwd = net.forwarding
    orig_v4, orig_v6 = fwd.read_ipv4(), fwd.read_ipv6()

    # No link-local pair -> NDP unavailable; spoofer must report it off.
    inert = _spoofer(net, with_v6=False)
    assert inert.ipv6_mitm_available is False
    assert inert.status().ipv6_mitm_available is False

    spoofer = _spoofer(net)
    assert spoofer.ipv6_mitm_available
    spoofer.start()
    fw = make_firewall_backend(net.runner("attacker"))
    fw.ensure_rules()
    reg = HostRegistry(clock=time.time)
    victim = _seed_victim(reg)
    try:
        spoofer.add(victim)
        time.sleep(0.5)

        out6 = fw.set_name(Direction.OUTGOING, 6)
        in6 = fw.set_name(Direction.INCOMING, 6)
        fw.apply_membership([_mc(out6, VICTIM_V6), _mc(in6, VICTIM_V6)])
        assert VICTIM_V6 in net.ipset_members("attacker", out6)
        assert VICTIM_V6 in net.ipset_members("attacker", in6)

        # NDP MITM requires the attacker bridge's IPv6 forwarding to be on.
        assert fwd.read_ipv6() == 1, "spoofer did not enable IPv6 forwarding"

        # Teardown: remove v6 memberships, stop spoofer (RA lifetime 0 + restore).
        fw.apply_membership([_mc(out6, VICTIM_V6, False), _mc(in6, VICTIM_V6, False)])
        spoofer.stop()
        time.sleep(0.5)

        assert net.ipset_members("attacker", out6) == set()
        assert net.ipset_members("attacker", in6) == set()
        assert fwd.read_ipv4() == orig_v4, "v4 forwarding not restored"
        assert fwd.read_ipv6() == orig_v6, "v6 iface forwarding not restored"
        # RA lifetime-0 must have pulled the victim's default v6 route.
        defaults = net.runner("victim").run(
            ["ip", "-6", "route", "show", "default"], check=False
        ).stdout
        assert "via fe80::" not in defaults, f"victim v6 default route not flushed: {defaults}"
        # Neighbour entries no longer point at the attacker bridge MAC.
        import json
        for role in ("victim", "gateway"):
            out = net.runner(role).run(["ip", "-6", "-j", "neigh", "show"], check=True).stdout
            for entry in json.loads(out or "[]"):
                assert entry.get("lladdr", "").lower() != net.mac("attacker") or \
                    "STALE" in str(entry.get("state", "")), \
                    f"{role} still resolving via attacker: {entry}"
    finally:
        spoofer.stop()
        assert fwd.read_ipv4() == orig_v4 and fwd.read_ipv6() == orig_v6


# -- 4. Limit shaping ----------------------------------------------------------


def test_limit_shape_both_directions(net: NetnsHarness) -> None:
    """SHAPE creates valid tc classes/filters; 10:30 default carries unclassified
    traffic; STEALTH adds netem; cleanup removes the owned root entirely."""
    att = net.runner("attacker")
    from evillimiter.networking.traffic_control import RootState, TcController

    tc = TcController("evlbr", att)
    assert tc.burst_bytes(BitRate(16_000_000)) == 20_000  # 10 ms bucket, above floor
    assert tc.burst_bytes(BitRate(500_000)) == 1_600  # 625 B -> floored
    assert tc.burst_bytes(BitRate(1_000)) == 1_600  # below floor -> floored

    tc.ensure_root()
    rate = BitRate(500_000)
    tc.add_shape(1, [HostAddress(4, VICTIM_IP)], Direction.OUTGOING, rate, LimitProfile.SHAPE)
    tc.add_shape(2, [HostAddress(6, VICTIM_V6)], Direction.INCOMING, rate, LimitProfile.STEALTH)
    try:
        cls = att.run(["tc", "-j", "class", "show", "dev", "evlbr"], check=True).stdout
        import json
        handles = {c.get("handle") for c in json.loads(cls)}
        assert {"10:30", "10:1", "10:2"} <= handles, f"classes missing: {handles}"
        assert "burst" in cls, "burst not applied to a class"
        qdiscs = att.run(["tc", "qdisc", "show", "dev", "evlbr"], check=True).stdout
        assert "netem" in qdiscs, "STEALTH profile must add a netem qdisc"

        # Unclassified traffic still flows through the default class.
        assert net.udp_delivered("gateway", "victim", UDP_PORT), (
            "default class 10:30 must keep unclassified traffic passing")

        tc.cleanup_owned()
        assert tc.probe_root() is RootState.ABSENT, "owned tc root not removed"
        assert "netem" not in att.run(
            ["tc", "qdisc", "show", "dev", "evlbr"], check=True
        ).stdout, "netem qdisc survived cleanup"
    finally:
        tc.cleanup_owned()
        tc.release_id(1)
        tc.release_id(2)


# -- 6. IP change re-applies the block --------------------------------------------


def test_ip_change_reapplies_block(net: NetnsHarness) -> None:
    """Victim IP change + IPv6 privacy rotation: re-blocked on the new address,
    old member removed at refcount zero, TTL prune drops the stale rule."""
    limiter = _limiter(net)
    att = net.runner("attacker")
    fw = make_firewall_backend(att)
    old = _seed_victim(HostRegistry(clock=time.time))
    limiter.apply(old, Direction.BOTH, BLOCK)
    out4 = fw.set_name(Direction.OUTGOING, 4)
    in4 = fw.set_name(Direction.INCOMING, 4)
    out6 = fw.set_name(Direction.OUTGOING, 6)
    in6 = fw.set_name(Direction.INCOMING, 6)
    victim = net.runner("victim")
    new_v4, new_v6 = "10.77.0.20", "fd77::20"
    try:
        # Victim renumbers: new v4 + rotated v6 privacy address.
        victim.run(["ip", "addr", "add", f"{new_v4}/24", "dev", "evic"], check=True)
        victim.run(["ip", "addr", "del", f"{VICTIM_IP}/24", "dev", "evic"], check=True)
        victim.run(["ip", "-6", "addr", "add", f"{new_v6}/64", "dev", "evic", "nodad"],
                   check=True)
        victim.run(["ip", "-6", "addr", "del", f"{VICTIM_V6}/64", "dev", "evic"], check=True)

        new_addrs = [HostAddress(4, new_v4), HostAddress(6, new_v6)]
        old_addrs = list(old.addresses)
        old.add_addresses(new_addrs, time.time())
        limiter.refresh_addresses(old, old_addrs, new_addrs)

        assert new_v4 in net.ipset_members("attacker", out4)
        assert new_v4 in net.ipset_members("attacker", in4)
        assert new_v6 in net.ipset_members("attacker", out6)
        assert new_v6 in net.ipset_members("attacker", in6)
        assert VICTIM_IP not in net.ipset_members("attacker", out4), "old v4 member kept"
        assert VICTIM_V6 not in net.ipset_members("attacker", out6), "old v6 member kept"

        # TTL prune: addresses unseen past the TTL expire; their rules must go.
        pruned = old.prune_addresses(now=time.time() + 1000.0, ttl=900.0)
        assert set(old_addrs) <= set(pruned), "old addresses should expire past TTL"
        limiter.refresh_addresses(old, list(pruned), [])
        for name, addr in ((out4, new_v4), (in4, new_v4), (out6, new_v6), (in6, new_v6)):
            assert addr not in net.ipset_members("attacker", name), (
                f"stale rule for {addr} survived TTL prune in {name}")
    finally:
        limiter.cleanup()

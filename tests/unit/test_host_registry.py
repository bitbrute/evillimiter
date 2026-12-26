"""Tests for the HostRegistry ownership index, events and sweeps."""

from __future__ import annotations

import threading

import pytest

from evillimiter.networking.host import (
    Host,
    HostFingerprint,
    HostObservation,
    HostState,
    HostUpdate,
    HostUpdateKind,
    NameSource,
)
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_parser import ip_int
from evillimiter.networking.policy_model import HostAddress


MAC_A = "02:00:00:00:00:0a"
MAC_B = "02:00:00:00:00:0b"
MAC_A_UPPER = "02:00:00:00:00:0A"

V4_A = HostAddress(4, "192.168.1.10")
V4_B = HostAddress(4, "192.168.1.20")
V6_A = HostAddress(6, "2001:db8::10")
V6_B = HostAddress(6, "2001:db8::20")


def _key(address: HostAddress) -> tuple[int, int]:
    return (address.family, ip_int(address.address))


class Recorder:
    def __init__(self) -> None:
        self.updates: list[HostUpdate] = []

    def __call__(self, update: HostUpdate) -> None:
        self.updates.append(update)


def test_observation_normalizes_mac_and_sorts_addresses():
    obs = HostObservation(
        MAC_A_UPPER,
        addresses=[V6_A, V4_B, V4_A, V4_A],
        name="laptop",
        name_source=NameSource.DHCP,
        vendor="Acme",
        observed_at=100.0,
    )

    assert obs.mac == MAC_A
    assert obs.addresses == (V4_A, V4_B, V6_A)
    assert obs.name == "laptop"
    assert obs.name_source is NameSource.DHCP
    assert obs.vendor == "Acme"
    assert obs.observed_at == 100.0


def test_observe_new_host_emits_new_once_and_normalizes_duplicate_mac():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    update = registry.observe(
        HostObservation(MAC_A_UPPER, [V4_A], name="laptop", name_source=NameSource.DHCP, observed_at=10.0)
    )

    assert update.kind is HostUpdateKind.NEW
    assert update.host.mac == MAC_A
    assert update.old_addresses == ()
    assert update.new_addresses == (V4_A,)
    assert update.host.first_seen == 10.0
    assert update.host.last_seen == 10.0
    assert update.host.name == "laptop"
    assert listener.updates == [update]

    # Duplicate observation, including mixed-case MAC, collapses into one host.
    duplicate = registry.observe(HostObservation(MAC_A, [V4_A], observed_at=20.0))
    assert duplicate.kind is HostUpdateKind.UPDATED
    assert duplicate.host is update.host
    assert duplicate.old_addresses == (V4_A,)
    assert duplicate.new_addresses == (V4_A,)
    assert duplicate.host.last_seen == 20.0
    assert len(registry.snapshot()) == 1
    assert listener.updates[-1] is duplicate
    assert registry.get_by_mac(MAC_A_UPPER) is update.host


def test_observe_rejects_non_observation():
    registry = HostRegistry()
    with pytest.raises(TypeError):
        registry.observe(object())  # type: ignore[arg-type]


def test_two_macs_with_same_fingerprint_never_merge():
    registry = HostRegistry()
    fingerprint = HostFingerprint(
        dhcp_option_55=(1, 3, 6, 15),
        dhcp_max_message_size=576,
        dhcp_vendor_class="vendor",
    )

    update_a = registry.observe(
        HostObservation(MAC_A, [V4_A], fingerprint=fingerprint, observed_at=10.0)
    )
    update_b = registry.observe(
        HostObservation(MAC_B, [V4_B], fingerprint=fingerprint, observed_at=20.0)
    )

    assert update_a.kind is HostUpdateKind.NEW
    assert update_b.kind is HostUpdateKind.NEW
    assert len(registry.snapshot()) == 2
    host_a = registry.get_by_mac(MAC_A)
    host_b = registry.get_by_mac(MAC_B)
    assert host_a is not host_b
    assert host_a.fingerprint == fingerprint
    assert host_b.fingerprint == fingerprint
    assert host_a.addresses == (V4_A,)
    assert host_b.addresses == (V4_B,)


def test_observe_merges_names_with_precedence_and_vendor_never_sets_name():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], vendor="Acme", observed_at=10.0))
    host = registry.get_by_mac(MAC_A)
    assert host.vendor == "Acme"
    assert host.name is None
    assert host.name_source is None

    first = registry.observe(
        HostObservation(
            MAC_A,
            observed_at=11.0,
            name="dns-name",
            name_source=NameSource.DNS,
        )
    )
    assert first.kind is HostUpdateKind.UPDATED
    assert host.name == "dns-name"
    assert host.name_source is NameSource.DNS

    lower = registry.observe(
        HostObservation(
            MAC_A,
            observed_at=12.0,
            name="mdns-lower",  # MDNS > DNS, so this replaces
            name_source=NameSource.MDNS,
        )
    )
    assert lower.kind is HostUpdateKind.UPDATED
    assert host.name == "mdns-lower"
    assert host.name_source is NameSource.MDNS

    manual = registry.observe(
        HostObservation(
            MAC_A,
            observed_at=13.0,
            name="manual",
            name_source=NameSource.MANUAL,
        )
    )
    assert manual.kind is HostUpdateKind.UPDATED
    assert host.name == "mdns-lower"
    assert host.name_source is NameSource.MDNS

    dhcp = registry.observe(
        HostObservation(
            MAC_A,
            observed_at=14.0,
            vendor="New Vendor",
            name="dhcp-name",
            name_source=NameSource.DHCP,
            fingerprint=HostFingerprint(dhcp_max_message_size=1500),
        )
    )
    assert dhcp.kind is HostUpdateKind.UPDATED
    assert host.name == "dhcp-name"
    assert host.name_source is NameSource.DHCP
    assert host.vendor == "New Vendor"
    assert host.fingerprint is not None
    assert host.fingerprint.dhcp_max_message_size == 1500


def test_manual_name_fills_empty_name_from_observation():
    registry = HostRegistry()
    update = registry.observe(
        HostObservation(
            MAC_A,
            name="manual",
            name_source=NameSource.MANUAL,
            observed_at=10.0,
        )
    )
    assert update.kind is HostUpdateKind.NEW
    assert update.host.name == "manual"
    assert update.host.name_source is NameSource.MANUAL


def test_multi_address_updates_emit_addresses_with_full_old_and_new_sets():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    new_update = registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))
    assert new_update.kind is HostUpdateKind.NEW
    assert listener.updates[-1].new_addresses == (V4_A,)

    addr_update = registry.observe(
        HostObservation(MAC_A, [V6_A, V4_A], observed_at=20.0)
    )
    assert addr_update.kind is HostUpdateKind.ADDRESSES
    assert addr_update.old_addresses == (V4_A,)
    assert addr_update.new_addresses == (V4_A, V6_A)
    host = registry.get_by_mac(MAC_A)
    assert host.addresses == (V4_A, V6_A)
    assert host.ip == V4_A.address

    idx = registry.address_index()
    assert idx[_key(V4_A)] is host
    assert idx[_key(V6_A)] is host
    assert registry.get_by_address(V4_A) is host
    assert registry.get_by_address(V6_A.address) is host


def test_ipv4_and_ipv6_integer_collision_uses_family_in_index():
    registry = HostRegistry()
    # IPv4 0.0.0.1 and IPv6 ::1 both have integer value 1.
    v4 = HostAddress(4, "0.0.0.1")
    v6 = HostAddress(6, "::1")

    registry.observe(HostObservation(MAC_A, [v4], observed_at=10.0))
    registry.observe(HostObservation(MAC_B, [v6], observed_at=10.0))

    idx = registry.address_index()
    assert idx[(4, 1)].mac == MAC_A
    assert idx[(6, 1)].mac == MAC_B
    assert registry.get_by_address(v4).mac == MAC_A
    assert registry.get_by_address(v6).mac == MAC_B


def test_address_conflict_latest_wins_moves_address_and_emits_for_both():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A, V6_A], observed_at=10.0))
    host_a = registry.get_by_mac(MAC_A)
    before = len(listener.updates)

    conflict = registry.observe(HostObservation(MAC_B, [V4_A], observed_at=20.0))

    events = listener.updates[before:]
    assert len(events) == 2
    by_mac = {event.host.mac: event for event in events}
    assert set(by_mac) == {MAC_A, MAC_B}
    assert by_mac[MAC_A].kind is HostUpdateKind.ADDRESSES
    assert by_mac[MAC_B].kind is HostUpdateKind.NEW

    # Old owner loses the address; new owner gains it; both hosts stay.
    assert by_mac[MAC_A].old_addresses == (V4_A, V6_A)
    assert by_mac[MAC_A].new_addresses == (V6_A,)
    assert by_mac[MAC_B].old_addresses == ()
    assert by_mac[MAC_B].new_addresses == (V4_A,)
    assert conflict is by_mac[MAC_B]
    assert conflict.kind is HostUpdateKind.NEW
    assert conflict.reason == "address_conflict"

    host_b = registry.get_by_mac(MAC_B)
    assert host_a is not host_b
    assert host_a.addresses == (V6_A,)
    assert host_b.addresses == (V4_A,)
    assert len(registry.snapshot()) == 2
    assert registry.get_by_address(V4_A) is host_b
    assert registry.address_index()[_key(V4_A)] is host_b
    assert registry.get_by_address(V6_A) is host_a


def test_stale_observation_does_not_steal_address_from_newer_owner():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=100.0))
    host_a = registry.get_by_mac(MAC_A)
    before = len(listener.updates)

    stale = registry.observe(HostObservation(MAC_B, [V4_A], observed_at=50.0))

    # Owner keeps the address; the stale claimant gets no address and no conflict event.
    assert registry.get_by_address(V4_A) is host_a
    assert registry.address_index()[_key(V4_A)] is host_a
    assert host_a.addresses == (V4_A,)
    assert host_a.address_last_seen(V4_A) == 100.0
    host_b = registry.get_by_mac(MAC_B)
    assert host_b is not None
    assert host_b.addresses == ()
    assert stale.host is host_b
    assert stale.new_addresses == ()
    events = listener.updates[before:]
    assert [event.host.mac for event in events] == [MAC_B]
    assert all(event.host is not host_a for event in events)

def test_equal_timestamp_observation_moves_address_to_incoming_host():
    registry = HostRegistry()
    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=100.0))

    registry.observe(HostObservation(MAC_B, [V4_A], observed_at=100.0))

    assert registry.get_by_address(V4_A).mac == MAC_B

def test_new_conflicting_host_emits_new_event():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))
    before = len(listener.updates)

    update = registry.observe(HostObservation(MAC_B, [V4_A], observed_at=20.0))

    new_events = [e for e in listener.updates[before:] if e.kind is HostUpdateKind.NEW]
    assert len(new_events) == 1
    assert new_events[0].host.mac == MAC_B
    assert new_events[0] is update

def test_address_conflict_for_existing_host_updates_both_indexes():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))
    host_a = registry.get_by_mac(MAC_A)
    registry.observe(HostObservation(MAC_B, [V4_B], observed_at=20.0))
    host_b = registry.get_by_mac(MAC_B)
    before = len(listener.updates)

    update = registry.observe(HostObservation(MAC_B, [V4_A], observed_at=30.0))

    events = listener.updates[before:]
    assert len(events) == 2
    assert {event.host.mac for event in events} == {MAC_A, MAC_B}
    assert all(event.kind is HostUpdateKind.ADDRESSES for event in events)
    assert update.host is host_b
    assert host_a.addresses == ()
    assert host_b.addresses == (V4_A, V4_B)
    assert registry.get_by_address(V4_A) is host_b
    assert registry.get_by_address(V4_B) is host_b
    assert registry.address_index()[_key(V4_A)] is host_b


def test_sweep_states_active_stale_ghost_once_and_reobservation_resets():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=1000.0))
    host = registry.get_by_mac(MAC_A)
    before = len(listener.updates)

    # Before active timeout: stays ACTIVE, no events.
    assert registry.sweep_states(1119.9, active_timeout=120.0, ghost_timeout=600.0) == []
    assert host.state is HostState.ACTIVE
    assert len(listener.updates) == before

    # At active timeout: ACTIVE -> STALE, emit UPDATED exactly once.
    stale_updates = registry.sweep_states(
        1120.0, active_timeout=120.0, ghost_timeout=600.0
    )
    assert len(stale_updates) == 1
    assert stale_updates[0].kind is HostUpdateKind.UPDATED
    assert stale_updates[0].host is host
    assert stale_updates[0].old_addresses == (V4_A,)
    assert stale_updates[0].new_addresses == (V4_A,)
    assert stale_updates[0].reason == "active_timeout"
    assert host.state is HostState.STALE
    assert listener.updates[-1] is stale_updates[0]

    # Repeated sweeps before ghost timeout do not re-emit UPDATED.
    assert registry.sweep_states(1200.0, active_timeout=120.0, ghost_timeout=600.0) == []
    assert host.state is HostState.STALE
    assert len(listener.updates) == before + 1

    # Scan absence/sweep before ghost threshold never marks GONE.
    assert registry.get_by_mac(MAC_A) is host

    # At ghost timeout: STALE -> GHOST, emit GONE once; host retained.
    gone_updates = registry.sweep_states(
        1600.0, active_timeout=120.0, ghost_timeout=600.0
    )
    assert len(gone_updates) == 1
    assert gone_updates[0].kind is HostUpdateKind.GONE
    assert gone_updates[0].host is host
    assert gone_updates[0].reason == "ghost_timeout"
    assert host.state is HostState.GHOST
    assert registry.get_by_mac(MAC_A) is host
    assert registry.snapshot() == (host,)

    # GONE emitted once for the state transition.
    assert registry.sweep_states(1700.0, active_timeout=120.0, ghost_timeout=600.0) == []
    assert len(listener.updates) == before + 2

    # Re-observation resets to ACTIVE and emits UPDATED (not NEW).
    revived = registry.observe(HostObservation(MAC_A, [V4_A], observed_at=1800.0))
    assert revived.kind is HostUpdateKind.UPDATED
    assert revived.host is host
    assert host.state is HostState.ACTIVE
    assert host.last_seen == 1800.0
    assert host.first_seen == 1000.0
    assert len(registry.snapshot()) == 1

    # A later ghost timeout can fire again after re-observation.
    gone_again = registry.sweep_states(2400.0, active_timeout=120.0, ghost_timeout=600.0)
    assert [u.kind for u in gone_again] == [HostUpdateKind.GONE]
    assert gone_again[0].host is host
    assert host.state is HostState.GHOST


def test_sweep_states_directly_to_ghost_emits_only_gone():
    registry = HostRegistry()
    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=0.0))
    host = registry.get_by_mac(MAC_A)

    updates = registry.sweep_states(700.0, active_timeout=120.0, ghost_timeout=600.0)

    assert len(updates) == 1
    assert updates[0].kind is HostUpdateKind.GONE
    assert host.state is HostState.GHOST


def test_sweep_states_default_thresholds_and_validation():
    registry = HostRegistry()
    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=1000.0))
    host = registry.get_by_mac(MAC_A)

    assert registry.sweep_states(1119.0) == []
    assert host.state is HostState.ACTIVE
    assert len(registry.sweep_states(1120.0)) == 1
    assert host.state is HostState.STALE
    assert len(registry.sweep_states(1600.0)) == 1
    assert host.state is HostState.GHOST

    with pytest.raises(ValueError):
        registry.sweep_states(0.0, active_timeout=-1.0, ghost_timeout=600.0)
    with pytest.raises(ValueError):
        registry.sweep_states(0.0, active_timeout=120.0, ghost_timeout=60.0)


def test_mark_gone_transitions_and_emits_once():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    assert registry.mark_gone("02:00:00:00:00:99") is None

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=100.0))
    host = registry.get_by_mac(MAC_A)
    before = len(listener.updates)

    update = registry.mark_gone(MAC_A_UPPER)
    assert update is not None
    assert update.kind is HostUpdateKind.GONE
    assert update.host is host
    assert update.old_addresses == (V4_A,)
    assert update.new_addresses == (V4_A,)
    assert update.reason == "mark_gone"
    assert host.state is HostState.GHOST
    assert listener.updates[-1] is update
    assert len(listener.updates) == before + 1

    assert registry.mark_gone(MAC_A) is None
    assert len(listener.updates) == before + 1
    assert host.state is HostState.GHOST

    # Host stays registered until re-observed (not removed).
    assert registry.get_by_mac(MAC_A) is host

    revived = registry.observe(HostObservation(MAC_A, [V4_A], observed_at=200.0))
    assert revived.kind is HostUpdateKind.UPDATED
    assert host.state is HostState.ACTIVE

    # Can transition to GONE again after reactivation.
    again = registry.mark_gone(MAC_A)
    assert again is not None
    assert again.kind is HostUpdateKind.GONE


def test_prune_addresses_removes_stale_with_addresses_event_and_keeps_fresh():
    registry = HostRegistry()
    listener = Recorder()
    registry.add_listener(listener)

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=0.0))
    registry.observe(HostObservation(MAC_A, [V6_A], observed_at=500.0))
    host = registry.get_by_mac(MAC_A)
    assert host.addresses == (V4_A, V6_A)
    before = len(listener.updates)

    # V4 age is 1000 (> 900 TTL), V6 age is 500 (fresh).
    updates = registry.prune_addresses(1000.0, ttl=900.0)
    assert len(updates) == 1
    update = updates[0]
    assert update.kind is HostUpdateKind.ADDRESSES
    assert update.host is host
    assert update.old_addresses == (V4_A, V6_A)
    assert update.new_addresses == (V6_A,)
    assert update.reason == "address_ttl"
    assert listener.updates[-1] is update
    assert host.addresses == (V6_A,)
    assert host.ip == V6_A.address

    idx = registry.address_index()
    assert _key(V4_A) not in idx
    assert idx[_key(V6_A)] is host
    assert registry.get_by_address(V4_A) is None
    assert registry.get_by_address(V6_A) is host

    # Repeating prune before V6 expires emits nothing.
    assert registry.prune_addresses(1001.0, ttl=900.0) == []
    assert len(listener.updates) == before + 1

    # After V6 expires it is removed too; host stays with no addresses.
    later = registry.prune_addresses(1401.0, ttl=900.0)
    assert len(later) == 1
    assert later[0].old_addresses == (V6_A,)
    assert later[0].new_addresses == ()
    assert host.addresses == ()
    assert host.ip is None
    assert registry.address_index() == {}
    assert registry.get_by_mac(MAC_A) is host


def test_prune_addresses_validates_ttl():
    registry = HostRegistry()
    with pytest.raises(ValueError):
        registry.prune_addresses(0.0, ttl=-0.1)


def test_listener_exception_is_isolated_and_other_listeners_run():
    registry = HostRegistry()
    seen: list[HostUpdate] = []

    def bad_listener(update: HostUpdate) -> None:
        raise RuntimeError("listener boom")

    registry.add_listener(bad_listener)
    registry.add_listener(seen.append)

    update = registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))

    assert seen == [update]
    assert registry.get_by_mac(MAC_A) is update.host


def test_listener_subscription_can_be_cancelled_and_invalid_callback_rejected():
    registry = HostRegistry()
    seen: list[HostUpdate] = []

    sub = registry.add_listener(seen.append)
    assert sub.active is True
    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))
    assert len(seen) == 1

    sub.cancel()
    assert sub.active is False
    sub.cancel()  # idempotent

    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=20.0))
    assert len(seen) == 1

    with pytest.raises(TypeError):
        registry.add_listener(object())  # type: ignore[arg-type]


def test_address_index_and_snapshot_return_copies():
    registry = HostRegistry()
    registry.observe(HostObservation(MAC_B, [V6_B], observed_at=10.0))
    registry.observe(HostObservation(MAC_A, [V4_A, V6_A], observed_at=20.0))
    host_a = registry.get_by_mac(MAC_A)
    host_b = registry.get_by_mac(MAC_B)

    idx = registry.address_index()
    idx.clear()
    idx[_key(V4_A)] = host_b
    fresh = registry.address_index()
    assert fresh[_key(V4_A)] is host_a
    assert fresh[_key(V6_A)] is host_a
    assert fresh[_key(V6_B)] is host_b

    # Deterministic (family, ip_int) primary-address ordering.
    assert registry.snapshot() == (host_a, host_b)
    assert registry.snapshot() == (host_a, host_b)
    assert registry.snapshot() is not registry.snapshot()


def test_get_by_mac_and_address_handle_missing_and_invalid_values():
    registry = HostRegistry()
    registry.observe(HostObservation(MAC_A, [V4_A], observed_at=10.0))
    host = registry.get_by_mac(MAC_A)

    assert registry.get_by_mac(MAC_A_UPPER) is host
    assert registry.get_by_mac(MAC_B) is None
    assert registry.get_by_mac("not-a-mac") is None

    assert registry.get_by_address(V4_A) is host
    assert registry.get_by_address(V4_A.address) is host
    assert registry.get_by_address(V6_B) is None
    assert registry.get_by_address("not-an-ip") is None
    assert registry.get_by_address(V6_A.address) is None


def test_default_observation_timestamp_uses_clock():
    now = [1000.0]
    registry = HostRegistry(clock=lambda: now[0])

    update = registry.observe(HostObservation(MAC_A, [V4_A]))
    assert update.host.first_seen == 1000.0
    assert update.host.last_seen == 1000.0

    now[0] = 1010.0
    updated = registry.observe(HostObservation(MAC_A, [V4_A]))
    assert updated.kind is HostUpdateKind.UPDATED
    assert updated.host.last_seen == 1010.0
    assert updated.host.first_seen == 1000.0


def test_concurrent_observations_are_consistent():
    registry = HostRegistry()
    barrier = threading.Barrier(8)

    def observe(index: int) -> None:
        address = HostAddress(4, f"10.0.0.{index + 1}")
        barrier.wait()
        for step in range(20):
            registry.observe(
                HostObservation(
                    MAC_A,
                    [address],
                    observed_at=1000.0 + index * 100 + step * 0.01,
                )
            )

    threads = [threading.Thread(target=observe, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    hosts = registry.snapshot()
    assert len(hosts) == 1
    host = hosts[0]
    assert len(host.addresses) == 8
    idx = registry.address_index()
    assert len(idx) == 8
    assert all(owner is host for owner in idx.values())


def test_registry_admission_cap_drops_new_macs_keeps_known_updating():
    """I2: observing cap+1 distinct MACs keeps len <= cap; known MACs still update."""
    registry = HostRegistry(clock=lambda: 0.0, max_hosts=3)
    macs = [f"02:00:00:00:00:{i:02x}" for i in range(1, 5)]
    for i, mac in enumerate(macs[:3]):
        assert registry.observe(HostObservation(mac, [HostAddress(4, f"192.168.1.{10 + i}")], observed_at=1.0)) is not None
    refused = registry.observe(HostObservation(macs[3], [HostAddress(4, "192.168.1.99")], observed_at=2.0))
    assert refused is None
    assert len(registry.snapshot()) <= 3
    assert registry.get_by_mac(macs[3]) is None
    assert registry.dropped_admissions == 1
    update = registry.observe(HostObservation(macs[0], [HostAddress(4, "192.168.1.50")], observed_at=3.0))
    assert update is not None
    assert HostAddress(4, "192.168.1.50") in registry.get_by_mac(macs[0]).addresses

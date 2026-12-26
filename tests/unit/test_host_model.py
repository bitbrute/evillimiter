"""Tests for the normalized Host model, fingerprints and policies."""

from __future__ import annotations

import hashlib
import json

import pytest

from evillimiter.networking.host import (
    Host,
    HostFingerprint,
    HostState,
    NameSource,
)
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    LimitProfile,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.utils import BitRate


MAC = "aa:bb:cc:dd:ee:ff"
MAC_UPPER = "AA:BB:CC:DD:EE:FF"
V4 = HostAddress(4, "192.168.1.10")
V4_OTHER = HostAddress(4, "192.168.1.11")
V6 = HostAddress(6, "2001:db8::10")
V6_OTHER = HostAddress(6, "2001:db8::1")


def _limit(rate: int = 100000) -> PolicySpec:
    return PolicySpec(
        PolicyKind.LIMIT,
        rate=BitRate(rate),
        profile=LimitProfile.SHAPE,
    )


# Enums


def test_host_state_members():
    assert {state.name for state in HostState} == {"ACTIVE", "GHOST", "STALE"}
    assert HostState.ACTIVE.value == "active"
    assert HostState.GHOST.value == "ghost"
    assert HostState.STALE.value == "stale"


def test_name_source_members_and_precedence_values():
    assert {source.name for source in NameSource} == {
        "DHCP",
        "MDNS",
        "NETBIOS",
        "SSDP",
        "DNS",
        "MANUAL",
    }
    assert NameSource.DHCP.value == "dhcp"
    assert NameSource.MANUAL.value == "manual"


# MAC normalization and identity


def test_host_normalizes_mac_and_equality_hash_use_normalized_mac():
    lower = Host(MAC)
    upper = Host(MAC_UPPER)

    assert lower.mac == MAC
    assert upper.mac == MAC
    assert lower == upper
    assert hash(lower) == hash(upper)

    # Equality is by MAC, even if the other fields differ.
    upper.name = "other-name"
    assert lower == upper
    assert len({lower, upper}) == 1


def test_host_rejects_invalid_mac():
    for bad in ("", "not-a-mac", "aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-ff", None, 123):
        with pytest.raises(ValueError):
            Host(bad)  # type: ignore[arg-type]


def test_randomized_mac_checks_locally_administered_bit():
    assert Host("02:00:00:00:00:01").randomized_mac is True
    assert Host("03:00:00:00:00:01").randomized_mac is True
    assert Host("aa:bb:cc:dd:ee:ff").randomized_mac is True
    assert Host("00:00:00:00:00:01").randomized_mac is False
    assert Host("fc:00:00:00:00:01").randomized_mac is False
    assert Host("24:00:00:00:00:01").randomized_mac is False


# Name precedence and vendor behavior


@pytest.mark.parametrize(
    ("higher", "lower"),
    [
        (NameSource.DHCP, NameSource.MDNS),
        (NameSource.DHCP, NameSource.MANUAL),
        (NameSource.MDNS, NameSource.NETBIOS),
        (NameSource.MDNS, NameSource.SSDP),
        (NameSource.NETBIOS, NameSource.SSDP),
        (NameSource.NETBIOS, NameSource.DNS),
        (NameSource.SSDP, NameSource.DNS),
        (NameSource.SSDP, NameSource.MANUAL),
        (NameSource.DNS, NameSource.MANUAL),
    ],
)
def test_name_precedence_lower_priority_does_not_overwrite_higher(higher, lower):
    host = Host(MAC)

    assert host.merge_name("high-name", higher) is True
    assert host.merge_name("low-name", lower) is False
    assert host.name == "high-name"
    assert host.name_source is higher


def test_name_precedence_allows_higher_priority_to_replace_and_preserves_source():
    host = Host(MAC)

    assert host.merge_name("manual-name", NameSource.MANUAL) is True
    assert host.name == "manual-name"
    assert host.name_source is NameSource.MANUAL

    assert host.merge_name("dns-name", NameSource.DNS) is True
    assert host.name == "dns-name"
    assert host.name_source is NameSource.DNS

    assert host.merge_name("ssdp-name", NameSource.SSDP) is True
    assert host.merge_name("netbios-name", NameSource.NETBIOS) is True
    assert host.merge_name("mdns-name", NameSource.MDNS) is True
    assert host.merge_name("dhcp-name", NameSource.DHCP) is True

    assert host.name == "dhcp-name"
    assert host.name_source is NameSource.DHCP


def test_manual_name_only_fills_empty_and_blank_names_ignored():
    host = Host(MAC)

    assert host.merge_name("   ", NameSource.DHCP) is False
    assert host.merge_name("", NameSource.DHCP) is False
    assert host.merge_name(None, NameSource.DHCP) is False
    assert host.name is None
    assert host.name_source is None

    assert host.merge_name("manual", NameSource.MANUAL) is True
    assert host.name == "manual"
    assert host.name_source is NameSource.MANUAL

    assert host.merge_name("", NameSource.MANUAL) is False
    assert host.name == "manual"


def test_same_source_can_refresh_name_and_same_value_is_noop():
    host = Host(MAC)

    assert host.merge_name("first", NameSource.DHCP) is True
    assert host.merge_name("first", NameSource.DHCP) is False
    assert host.merge_name("second", NameSource.DHCP) is True
    assert host.name == "second"
    assert host.name_source is NameSource.DHCP


def test_vendor_never_populates_name():
    host = Host(MAC, vendor="Acme Networks")

    assert host.vendor == "Acme Networks"
    assert host.name is None
    assert host.name_source is None


# Fingerprints


def test_fingerprint_computes_dhcp_hash_only_for_non_empty_option_55():
    option_55 = (1, 3, 6, 15, 31, 33)
    fingerprint = HostFingerprint(
        dhcp_option_55=option_55,
        dhcp_hash=None,
        dhcp_max_message_size=1500,
        dhcp_vendor_class="udhcp 1.30",
        dhcp_client_id_hash="client-hash",
        mdns_services=("_http._tcp", "_ipp._tcp"),
        upnp_model="Router",
        netbios_name="PC1",
    )

    expected_hash = hashlib.sha256(bytes(option_55)).hexdigest()
    assert fingerprint.dhcp_hash == expected_hash
    assert fingerprint.dhcp_option_55 == option_55
    assert fingerprint.dhcp_max_message_size == 1500
    assert fingerprint.dhcp_vendor_class == "udhcp 1.30"
    assert fingerprint.dhcp_client_id_hash == "client-hash"
    assert fingerprint.mdns_services == ("_http._tcp", "_ipp._tcp")
    assert fingerprint.upnp_model == "Router"
    assert fingerprint.netbios_name == "PC1"

    empty = HostFingerprint(dhcp_option_55=(), dhcp_hash=None)
    assert empty.dhcp_hash is None
    assert empty.dhcp_option_55 == ()
    assert empty.mdns_services == ()
    assert empty.dhcp_max_message_size is None


def test_fingerprint_recomputes_canonical_hash_for_passed_mismatched_hash():
    option_55 = (1, 2, 3)
    fingerprint = HostFingerprint(
        dhcp_option_55=option_55,
        dhcp_hash="not-the-right-hash",
    )
    assert fingerprint.dhcp_hash == hashlib.sha256(bytes(option_55)).hexdigest()


def test_host_merge_fingerprint_merges_fields_and_services():
    host = Host(MAC)
    assert host.fingerprint is None

    updates = HostFingerprint(
        dhcp_option_55=(1, 3, 6, 15),
        dhcp_max_message_size=576,
        dhcp_vendor_class="vendor",
        dhcp_client_id_hash="client",
        mdns_services=("_http._tcp",),
        upnp_model="Model A",
        netbios_name="HOST1",
    )
    assert host.merge_fingerprint(updates) is True
    assert host.fingerprint is not None
    assert host.fingerprint.dhcp_hash == hashlib.sha256(
        bytes((1, 3, 6, 15))
    ).hexdigest()
    assert host.fingerprint.dhcp_max_message_size == 576
    assert host.fingerprint.dhcp_vendor_class == "vendor"
    assert host.fingerprint.dhcp_client_id_hash == "client"
    assert host.fingerprint.mdns_services == ("_http._tcp",)
    assert host.fingerprint.upnp_model == "Model A"
    assert host.fingerprint.netbios_name == "HOST1"

    # A partial update keeps previous provenance and unions services.
    assert (
        host.merge_fingerprint(
            {
                "dhcp_max_message_size": 1500,
                "mdns_services": ("_http._tcp", "_ipp._tcp"),
                "upnp_model": "Model B",
            }
        )
        is True
    )
    assert host.fingerprint.dhcp_option_55 == (1, 3, 6, 15)
    assert host.fingerprint.dhcp_vendor_class == "vendor"
    assert host.fingerprint.mdns_services == ("_http._tcp", "_ipp._tcp")
    assert host.fingerprint.dhcp_max_message_size == 1500
    assert host.fingerprint.upnp_model == "Model B"
    assert host.fingerprint.netbios_name == "HOST1"

    # No-op and empty updates do not change state.
    assert host.merge_fingerprint({}) is False
    assert host.merge_fingerprint(None) is False
    assert host.merge_fingerprint(HostFingerprint()) is False


# Addresses, primary IP, and sorting


def test_addresses_sorted_by_family_then_ip_integer():
    host = Host(
        MAC,
        [V6_OTHER, V4, V6, V4_OTHER],
    )

    assert host.addresses == (V4, V4_OTHER, V6_OTHER, V6)
    assert host.primary_ip == V4.address
    assert host.ip == V4.address
    assert host.ipv4_addresses == (V4, V4_OTHER)
    assert host.ipv6_addresses == (V6_OTHER, V6)


def test_ipv6_only_host_primary_ip_and_ip_are_ipv6():
    host = Host(MAC, [V6])

    assert host.addresses == (V6,)
    assert host.primary_ip == V6.address
    assert host.ip == V6.address
    assert host.ipv4_addresses == ()
    assert host.ipv6_addresses == (V6,)


def test_host_without_addresses_has_none_primary_ip():
    host = Host(MAC)
    assert host.addresses == ()
    assert host.primary_ip is None
    assert host.ip is None


def test_ip_property_is_read_only():
    host = Host(MAC, [V4])

    with pytest.raises(AttributeError):
        host.ip = "10.0.0.1"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        host.primary_ip = "10.0.0.1"  # type: ignore[misc]
    assert host.ip == V4.address


def test_add_addresses_updates_set_and_timestamps():
    host = Host(MAC, first_seen=100.0, last_seen=100.0)

    added = host.add_addresses([V6, V4], now=110.0)
    assert added == (V4, V6)
    assert host.addresses == (V4, V6)
    assert host.primary_ip == V4.address

    # Re-observing an existing address does not duplicate it and refreshes it.
    added_again = host.add_addresses([V6, V4], now=200.0)
    assert added_again == ()
    assert host.addresses == (V4, V6)

    removed = host.prune_addresses(now=1101.0, ttl=900.0)
    assert removed == (V4, V6)
    assert host.addresses == ()
    assert host.ip is None


def test_remove_addresses_updates_set_and_primary_ip():
    host = Host(MAC, [V4, V6])

    removed = host.remove_addresses([V4], now=200.0)

    assert removed == (V4,)
    assert host.addresses == (V6,)
    assert host.ip == V6.address
    assert host.primary_ip == V6.address
    assert host.remove_addresses([V4], now=210.0) == ()
    assert host.remove_addresses([], now=220.0) == ()


def test_prune_addresses_uses_per_address_last_seen_and_ttl():
    host = Host(MAC, [V4], first_seen=0.0, last_seen=0.0)
    host.add_addresses([V6], now=500.0)

    # Not older than TTL yet for the old IPv4 address (age == ttl).
    assert host.prune_addresses(now=900.0, ttl=900.0) == ()
    assert host.addresses == (V4, V6)

    # V4 is now older than TTL, V6 remains fresh.
    assert host.prune_addresses(now=901.0, ttl=900.0) == (V4,)
    assert host.addresses == (V6,)
    assert host.ip == V6.address


def test_prune_addresses_zero_and_invalid_ttl():
    host = Host(MAC, [V4], last_seen=0.0)
    assert host.prune_addresses(now=1.0, ttl=0.0) == (V4,)
    with pytest.raises(ValueError):
        Host(MAC).prune_addresses(now=1.0, ttl=-1.0)


# Policies and derived state


def test_default_policies_are_none_and_blocked_limited_derived():
    host = Host(MAC)

    assert host.upload_policy == PolicySpec.none()
    assert host.download_policy == PolicySpec.none()
    assert host.blocked is False
    assert host.limited is False
    assert host.spoofed is False
    assert host.watched is False

    block = PolicySpec(PolicyKind.BLOCK)
    host.set_policy(Direction.OUTGOING, block)

    assert host.policy_for(Direction.OUTGOING) == block
    assert host.policy_for(Direction.INCOMING) == PolicySpec.none()
    assert host.blocked is True
    assert host.limited is False

    host.set_policy(Direction.INCOMING, _limit())

    assert host.download_policy.kind is PolicyKind.LIMIT
    assert host.blocked is True
    assert host.limited is True


def test_set_policy_both_and_direction_validation():
    host = Host(MAC)
    limit = _limit(200000)

    host.set_policy(Direction.BOTH, limit)
    assert host.upload_policy is limit
    assert host.download_policy is limit
    assert host.limited is True
    assert host.blocked is False

    host.set_policy(Direction.BOTH, PolicySpec.none())
    assert host.upload_policy == PolicySpec.none()
    assert host.download_policy == PolicySpec.none()

    with pytest.raises(ValueError):
        host.policy_for(Direction.BOTH)
    with pytest.raises(ValueError):
        host.policy_for(Direction.NONE)
    with pytest.raises(ValueError):
        host.set_policy(Direction.NONE, limit)
    with pytest.raises(TypeError):
        host.set_policy(Direction.OUTGOING, "not-a-policy")  # type: ignore[arg-type]


def test_state_first_seen_last_seen_defaults_and_overrides():
    host = Host(MAC, first_seen=10.0, last_seen=20.0)
    assert host.state is HostState.ACTIVE
    assert host.first_seen == 10.0
    assert host.last_seen == 20.0

    host2 = Host(MAC, last_seen=50.0)
    assert host2.first_seen == 50.0
    assert host2.last_seen == 50.0


def test_to_public_dict_is_json_serializable_and_contains_state():
    host = Host(
        MAC,
        [V4, V6],
        name="laptop",
        name_source=NameSource.DHCP,
        vendor="Acme",
        fingerprint=HostFingerprint(dhcp_option_55=(1, 3, 6)),
        first_seen=100.0,
        last_seen=200.0,
    )
    host.set_policy(Direction.OUTGOING, PolicySpec(PolicyKind.BLOCK))
    host.set_policy(Direction.INCOMING, _limit(500000))
    host.spoofed = True
    host.watched = True

    data = host.to_public_dict()
    json.dumps(data)  # must not raise

    assert data["mac"] == MAC
    assert data["ip"] == V4.address
    assert data["primary_ip"] == V4.address
    assert data["ipv4"] == [V4.address]
    assert data["ipv6"] == [V6.address]
    assert data["addresses"] == [
        {"family": 4, "address": V4.address},
        {"family": 6, "address": V6.address},
    ]
    assert data["name"] == "laptop"
    assert data["name_source"] == "dhcp"
    assert data["vendor"] == "Acme"
    assert data["state"] == "active"
    assert data["first_seen"] == 100.0
    assert data["last_seen"] == 200.0
    assert data["randomized_mac"] is True
    assert data["blocked"] is True
    assert data["limited"] is True
    assert data["spoofed"] is True
    assert data["watched"] is True
    assert data["fingerprint"]["dhcp_hash"] == hashlib.sha256(
        bytes((1, 3, 6))
    ).hexdigest()
    assert data["upload_policy"]["kind"] == "block"
    assert data["download_policy"]["kind"] == "limit"
    assert data["download_policy"]["rate"] == 500000

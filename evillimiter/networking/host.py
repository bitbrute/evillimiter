"""Normalized host identity, addresses, fingerprints and policy state."""

from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, Optional

from evillimiter.networking.packet_parser import ip_int, mac_int
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    PolicyKind,
    PolicySpec,
)


class HostState(Enum):
    """Lifecycle state of a known host."""

    ACTIVE = "active"
    GHOST = "ghost"
    STALE = "stale"


class NameSource(Enum):
    """Provenance of a host name."""

    DHCP = "dhcp"
    MDNS = "mdns"
    NETBIOS = "netbios"
    SSDP = "ssdp"
    DNS = "dns"
    MANUAL = "manual"


_NAME_PRECEDENCE = {
    NameSource.DHCP: 5,
    NameSource.MDNS: 4,
    NameSource.NETBIOS: 3,
    NameSource.SSDP: 2,
    NameSource.DNS: 1,
    NameSource.MANUAL: 0,
}

_FINGERPRINT_FIELDS = (
    "dhcp_option_55",
    "dhcp_hash",
    "dhcp_max_message_size",
    "dhcp_vendor_class",
    "dhcp_client_id_hash",
    "mdns_services",
    "upnp_model",
    "netbios_name",
)


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to lowercase colon form."""
    try:
        value = mac_int(mac)
    except (TypeError, ValueError):
        raise ValueError(f"invalid MAC address: {mac!r}") from None
    return ":".join(f"{octet:02x}" for octet in value.to_bytes(6, "big"))


def _coerce_name_source(source: Any) -> NameSource:
    if isinstance(source, NameSource):
        return source
    if isinstance(source, str):
        normalized = source.strip().lower()
        for member in NameSource:
            if member.value == normalized or member.name.lower() == normalized:
                return member
    raise ValueError(f"invalid name source: {source!r}")


def _address_sort_key(address: HostAddress) -> tuple[int, int]:
    return (address.family, ip_int(address.address))


def _normalize_addresses(
    addresses: Optional[Iterable[HostAddress]],
) -> tuple[HostAddress, ...]:
    if addresses is None:
        return ()
    unique: dict[HostAddress, None] = {}
    for address in addresses:
        if not isinstance(address, HostAddress):
            raise TypeError(
                "addresses must contain HostAddress instances, "
                f"got {type(address).__name__}"
            )
        unique[address] = None
    return tuple(sorted(unique, key=_address_sort_key))


def _normalize_mdns_services(services: Any) -> tuple[str, ...]:
    if services is None:
        return ()
    if isinstance(services, str):
        services = (services,)
    result: list[str] = []
    seen: set[str] = set()
    for service in services:
        text = str(service)
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result)


def _normalize_option_55(option_55: Any) -> tuple[int, ...]:
    if option_55 is None:
        return ()
    try:
        values = tuple(option_55)
    except TypeError as exc:
        raise ValueError("dhcp_option_55 must be an iterable of bytes") from exc
    normalized: list[int] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("dhcp_option_55 entries must be integers")
        if not 0 <= value <= 255:
            raise ValueError("dhcp_option_55 entries must be in 0..255")
        normalized.append(value)
    return tuple(normalized)


@dataclass(frozen=True)
class HostFingerprint:
    """Protocol-derived host fingerprint fields.

    ``dhcp_hash`` is always derived from the canonical option 55 bytes; it is
    never accepted as independent identity material.
    """

    dhcp_option_55: tuple[int, ...] = ()
    dhcp_hash: Optional[str] = None
    dhcp_max_message_size: Optional[int] = None
    dhcp_vendor_class: Optional[str] = None
    dhcp_client_id_hash: Optional[str] = None
    mdns_services: tuple[str, ...] = ()
    upnp_model: Optional[str] = None
    netbios_name: Optional[str] = None

    def __post_init__(self) -> None:
        option_55 = _normalize_option_55(self.dhcp_option_55)
        object.__setattr__(self, "dhcp_option_55", option_55)
        object.__setattr__(
            self, "mdns_services", _normalize_mdns_services(self.mdns_services)
        )
        if option_55:
            object.__setattr__(
                self,
                "dhcp_hash",
                hashlib.sha256(bytes(option_55)).hexdigest(),
            )
        else:
            object.__setattr__(self, "dhcp_hash", None)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "dhcp_option_55": list(self.dhcp_option_55),
            "dhcp_hash": self.dhcp_hash,
            "dhcp_max_message_size": self.dhcp_max_message_size,
            "dhcp_vendor_class": self.dhcp_vendor_class,
            "dhcp_client_id_hash": self.dhcp_client_id_hash,
            "mdns_services": list(self.mdns_services),
            "upnp_model": self.upnp_model,
            "netbios_name": self.netbios_name,
        }


def _coerce_policy(spec: Any) -> PolicySpec:
    if spec is None:
        return PolicySpec.none()
    if not isinstance(spec, PolicySpec):
        raise TypeError("policy must be a PolicySpec")
    return spec


def _policy_to_public(spec: PolicySpec) -> dict[str, Any]:
    schedule = None
    if spec.schedule is not None:
        schedule = {
            "days": sorted(spec.schedule.days),
            "start_minute": spec.schedule.start_minute,
            "end_minute": spec.schedule.end_minute,
        }
    return {
        "kind": spec.kind.value,
        "rate": spec.rate.rate if spec.rate is not None else None,
        "profile": spec.profile.value,
        "expires_at": spec.expires_at,
        "quota_bytes": spec.quota_bytes,
        "schedule": schedule,
    }


class Host:
    """Stable per-MAC host model with multiple addresses and policy state."""

    def __init__(
        self,
        mac: str,
        addresses: Iterable[HostAddress] = (),
        *,
        vendor: Optional[str] = None,
        name: Optional[str] = None,
        name_source: Optional[NameSource] = None,
        fingerprint: Optional[HostFingerprint] = None,
        state: HostState = HostState.ACTIVE,
        first_seen: Optional[float] = None,
        last_seen: Optional[float] = None,
        upload_policy: Optional[PolicySpec] = None,
        download_policy: Optional[PolicySpec] = None,
        spoofed: bool = False,
        watched: bool = False,
    ) -> None:
        self._mac = normalize_mac(mac)
        if not isinstance(state, HostState):
            raise ValueError(f"invalid host state: {state!r}")
        self.state = state

        now = time.time()
        if last_seen is None:
            last_seen_value = now
        else:
            last_seen_value = float(last_seen)
        if first_seen is None:
            first_seen_value = last_seen_value
        else:
            first_seen_value = float(first_seen)
        if not math.isfinite(first_seen_value) or not math.isfinite(last_seen_value):
            raise ValueError("host timestamps must be finite")
        self.first_seen = first_seen_value
        self.last_seen = last_seen_value

        normalized_addresses = _normalize_addresses(addresses)
        self._addresses: tuple[HostAddress, ...] = normalized_addresses
        self._address_seen: dict[HostAddress, float] = {
            address: last_seen_value for address in normalized_addresses
        }

        self.vendor: Optional[str] = vendor if vendor else None
        self.name: Optional[str] = None
        self.name_source: Optional[NameSource] = None
        self.fingerprint: Optional[HostFingerprint] = None
        if name is not None:
            self.merge_name(name, name_source)
        if fingerprint is not None:
            self.merge_fingerprint(fingerprint)

        self.upload_policy: PolicySpec = _coerce_policy(upload_policy)
        self.download_policy: PolicySpec = _coerce_policy(download_policy)
        self.spoofed = bool(spoofed)
        self.watched = bool(watched)

    # Identity -----------------------------------------------------------------

    @property
    def mac(self) -> str:
        return self._mac

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Host) and self._mac == other._mac

    def __hash__(self) -> int:
        return hash(self._mac)

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"Host(mac={self._mac!r}, addresses={self._addresses!r})"

    @property
    def randomized_mac(self) -> bool:
        return bool(int(self._mac[:2], 16) & 0x02)

    # Addresses ----------------------------------------------------------------

    @property
    def addresses(self) -> tuple[HostAddress, ...]:
        return self._addresses

    @property
    def ipv4_addresses(self) -> tuple[HostAddress, ...]:
        return tuple(address for address in self._addresses if address.family == 4)

    @property
    def ipv6_addresses(self) -> tuple[HostAddress, ...]:
        return tuple(address for address in self._addresses if address.family == 6)

    @property
    def primary_ip(self) -> Optional[str]:
        if not self._addresses:
            return None
        return self._addresses[0].address

    @property
    def ip(self) -> Optional[str]:
        """Compatibility alias for the primary address."""
        return self.primary_ip

    def address_last_seen(self, address: HostAddress) -> Optional[float]:
        return self._address_seen.get(address)

    def add_addresses(
        self, addresses: Iterable[HostAddress], now: float
    ) -> tuple[HostAddress, ...]:
        incoming = _normalize_addresses(addresses)
        if not incoming:
            return ()
        timestamp = float(now)
        added: list[HostAddress] = []
        existing = set(self._addresses)
        for address in incoming:
            self._address_seen[address] = timestamp
            if address not in existing:
                added.append(address)
                existing.add(address)
        if added:
            self._addresses = _normalize_addresses((*self._addresses, *added))
        return tuple(sorted(added, key=_address_sort_key))

    def remove_addresses(
        self, addresses: Iterable[HostAddress], now: float
    ) -> tuple[HostAddress, ...]:
        incoming = _normalize_addresses(addresses)
        if not incoming:
            return ()
        removed = [address for address in incoming if address in self._address_seen]
        if not removed:
            return ()
        removed_set = set(removed)
        for address in removed:
            self._address_seen.pop(address, None)
        self._addresses = tuple(
            address for address in self._addresses if address not in removed_set
        )
        return tuple(sorted(removed, key=_address_sort_key))

    def prune_addresses(
        self, now: float, ttl: float = 900.0
    ) -> tuple[HostAddress, ...]:
        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, (int, float))
            or not math.isfinite(ttl)
            or ttl < 0
        ):
            raise ValueError(f"ttl must be a non-negative finite number: {ttl!r}")
        current = float(now)
        stale = [
            address
            for address in self._addresses
            if current - self._address_seen[address] > ttl
        ]
        if not stale:
            return ()
        stale_set = set(stale)
        for address in stale:
            self._address_seen.pop(address, None)
        self._addresses = tuple(
            address for address in self._addresses if address not in stale_set
        )
        return tuple(stale)

    # Metadata -----------------------------------------------------------------

    def merge_name(self, name: Optional[str], source: Optional[NameSource]) -> bool:
        if name is None:
            return False
        if not isinstance(name, str):
            raise TypeError("name must be text")
        cleaned = name.strip()
        if not cleaned:
            return False
        resolved_source = (
            NameSource.MANUAL if source is None else _coerce_name_source(source)
        )
        if self.name:
            if resolved_source is NameSource.MANUAL:
                return False
            if self.name_source is None:
                self.name_source = NameSource.MANUAL
            if _NAME_PRECEDENCE[resolved_source] < _NAME_PRECEDENCE[self.name_source]:
                return False
            if (
                _NAME_PRECEDENCE[resolved_source]
                == _NAME_PRECEDENCE[self.name_source]
                and cleaned == self.name
            ):
                return False
        if cleaned == self.name and self.name_source is resolved_source:
            return False
        self.name = cleaned
        self.name_source = resolved_source
        return True

    def merge_fingerprint(
        self, updates: Any = None, **kwargs: Any
    ) -> bool:
        data: dict[str, Any] = {}
        if updates is not None:
            if isinstance(updates, HostFingerprint):
                data.update(
                    {field: getattr(updates, field) for field in _FINGERPRINT_FIELDS}
                )
            elif isinstance(updates, Mapping):
                data.update(updates)
            elif any(hasattr(updates, field) for field in _FINGERPRINT_FIELDS):
                data.update(
                    {
                        field: getattr(updates, field)
                        for field in _FINGERPRINT_FIELDS
                        if hasattr(updates, field)
                    }
                )
            else:
                raise TypeError("fingerprint updates must be a HostFingerprint or mapping")
        data.update(kwargs)

        current = self.fingerprint or HostFingerprint()
        option_55 = current.dhcp_option_55
        max_message_size = current.dhcp_max_message_size
        vendor_class = current.dhcp_vendor_class
        client_id_hash = current.dhcp_client_id_hash
        mdns_services = list(current.mdns_services)
        upnp_model = current.upnp_model
        netbios_name = current.netbios_name

        if "dhcp_option_55" in data and data["dhcp_option_55"]:
            candidate = _normalize_option_55(data["dhcp_option_55"])
            if candidate:
                option_55 = candidate
        if "dhcp_max_message_size" in data and data["dhcp_max_message_size"] is not None:
            max_message_size = data["dhcp_max_message_size"]
        if "dhcp_vendor_class" in data and data["dhcp_vendor_class"]:
            vendor_class = data["dhcp_vendor_class"]
        if "dhcp_client_id_hash" in data and data["dhcp_client_id_hash"]:
            client_id_hash = data["dhcp_client_id_hash"]
        if "mdns_services" in data and data["mdns_services"]:
            seen = set(mdns_services)
            for service in _normalize_mdns_services(data["mdns_services"]):
                if service not in seen:
                    seen.add(service)
                    mdns_services.append(service)
        if "upnp_model" in data and data["upnp_model"]:
            upnp_model = data["upnp_model"]
        if "netbios_name" in data and data["netbios_name"]:
            netbios_name = data["netbios_name"]

        merged = HostFingerprint(
            dhcp_option_55=option_55,
            dhcp_max_message_size=max_message_size,
            dhcp_vendor_class=vendor_class,
            dhcp_client_id_hash=client_id_hash,
            mdns_services=tuple(mdns_services),
            upnp_model=upnp_model,
            netbios_name=netbios_name,
        )
        if self.fingerprint is None and merged == HostFingerprint():
            return False
        if merged == self.fingerprint:
            return False
        self.fingerprint = merged
        return True

    # Policy -------------------------------------------------------------------

    @property
    def blocked(self) -> bool:
        return any(
            policy.kind is PolicyKind.BLOCK
            for policy in (self.upload_policy, self.download_policy)
        )

    @property
    def limited(self) -> bool:
        return any(
            policy.kind is PolicyKind.LIMIT
            for policy in (self.upload_policy, self.download_policy)
        )

    def policy_for(self, direction: Direction) -> PolicySpec:
        if direction == Direction.OUTGOING:
            return self.upload_policy
        if direction == Direction.INCOMING:
            return self.download_policy
        raise ValueError("policy_for requires Direction.OUTGOING or Direction.INCOMING")

    def set_policy(self, direction: Direction, spec: PolicySpec) -> None:
        if not isinstance(spec, PolicySpec):
            raise TypeError("spec must be a PolicySpec")
        try:
            resolved = Direction(direction)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid direction: {direction!r}") from exc
        if resolved is Direction.OUTGOING:
            self.upload_policy = spec
        elif resolved is Direction.INCOMING:
            self.download_policy = spec
        elif resolved is Direction.BOTH:
            self.upload_policy = spec
            self.download_policy = spec
        else:
            raise ValueError(f"invalid direction: {direction!r}")

    # Serialization ------------------------------------------------------------

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "mac": self._mac,
            "ip": self.ip,
            "primary_ip": self.primary_ip,
            "addresses": [
                {"family": address.family, "address": address.address}
                for address in self._addresses
            ],
            "ipv4": [address.address for address in self.ipv4_addresses],
            "ipv6": [address.address for address in self.ipv6_addresses],
            "vendor": self.vendor,
            "name": self.name,
            "name_source": (
                self.name_source.value if self.name_source is not None else None
            ),
            "fingerprint": (
                self.fingerprint.to_public_dict()
                if self.fingerprint is not None
                else None
            ),
            "state": self.state.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "randomized_mac": self.randomized_mac,
            "upload_policy": _policy_to_public(self.upload_policy),
            "download_policy": _policy_to_public(self.download_policy),
            "blocked": self.blocked,
            "limited": self.limited,
            "spoofed": self.spoofed,
            "watched": self.watched,
        }


@dataclass(frozen=True)
class HostObservation:
    """Observed candidate from passive discovery or scans."""

    mac: str
    addresses: tuple[HostAddress, ...] = ()
    name: Optional[str] = None
    name_source: Optional[NameSource] = None
    vendor: Optional[str] = None
    fingerprint: Optional[HostFingerprint] = None
    observed_at: Optional[float] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        object.__setattr__(self, "addresses", _normalize_addresses(self.addresses))
        if self.name_source is not None:
            object.__setattr__(
                self, "name_source", _coerce_name_source(self.name_source)
            )
        if self.fingerprint is not None and not isinstance(
            self.fingerprint, HostFingerprint
        ):
            if isinstance(self.fingerprint, Mapping):
                filtered = {
                    key: value
                    for key, value in self.fingerprint.items()
                    if key in _FINGERPRINT_FIELDS
                }
                object.__setattr__(
                    self, "fingerprint", HostFingerprint(**filtered)
                )
            else:
                raise TypeError("fingerprint must be a HostFingerprint or mapping")
        if self.observed_at is not None:
            if isinstance(self.observed_at, bool) or not isinstance(
                self.observed_at, (int, float)
            ):
                raise ValueError("observed_at must be a finite number")
            value = float(self.observed_at)
            if not math.isfinite(value):
                raise ValueError("observed_at must be a finite number")
            object.__setattr__(self, "observed_at", value)


class HostUpdateKind(Enum):
    NEW = "new"
    UPDATED = "updated"
    ADDRESSES = "addresses"
    GONE = "gone"


@dataclass(frozen=True)
class HostUpdate:
    kind: HostUpdateKind
    host: Host
    old_addresses: tuple[HostAddress, ...] = ()
    new_addresses: tuple[HostAddress, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, HostUpdateKind):
            raise ValueError(f"invalid host update kind: {self.kind!r}")
        if not isinstance(self.host, Host):
            raise TypeError("host must be a Host")
        object.__setattr__(
            self, "old_addresses", _normalize_addresses(self.old_addresses)
        )
        object.__setattr__(
            self, "new_addresses", _normalize_addresses(self.new_addresses)
        )

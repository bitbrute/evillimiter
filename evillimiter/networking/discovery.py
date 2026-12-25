"""Passive, continuous host discovery from bus frames.

``DiscoveryEngine`` subscribes to ARP, DHCP, mDNS, SSDP and NDP frames and
translates them into ``HostObservation`` values for the ``HostRegistry``.  It
never sends packets, opens sockets, or runs commands; bus callbacks only do
parsing-free bookkeeping and one registry ``observe`` call.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from typing import Any, Optional

from evillimiter.networking.host import (
    HostFingerprint,
    HostObservation,
    NameSource,
)
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import PacketFrame, PacketKind
from evillimiter.networking.policy_model import HostAddress

logger = logging.getLogger(__name__)

_RTYPE_A = 1
_RTYPE_PTR = 12
_RTYPE_AAAA = 28
_RTYPE_SRV = 33


def _usable_ip(text: Any) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        parsed = ipaddress.ip_address(text)
    except (TypeError, ValueError):
        return None
    if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
        return None
    if parsed.version == 4 and parsed.is_reserved:  # includes 255.255.255.255
        return None
    return parsed


def _host_address(text: Any) -> Optional[HostAddress]:
    parsed = _usable_ip(text)
    if parsed is None:
        return None
    return HostAddress(parsed.version, str(parsed))


def _usable_mac(mac: Any) -> Optional[str]:
    if not isinstance(mac, str):
        return None
    try:
        octets = [int(part, 16) for part in mac.split(":")]
    except ValueError:
        return None
    if len(octets) != 6 or octets == [0] * 6 or octets[0] & 1:
        return None  # zero, broadcast/multicast
    if octets == [0xFF] * 6:
        return None
    return mac.lower()


def _first_label(name: str) -> Optional[str]:
    label = name.rstrip(".").split(".", 1)[0]
    return label or None


class DiscoveryEngine:
    """Passive host discovery driven by ``PacketBus`` frame events."""

    _KINDS = (
        PacketKind.ARP,
        PacketKind.DHCP,
        PacketKind.MDNS,
        PacketKind.SSDP,
        PacketKind.NDP,
    )

    def __init__(
        self,
        bus: Any,
        registry: HostRegistry,
        *,
        include_ipv6: bool = True,
    ) -> None:
        self._bus = bus
        self._registry = registry
        self._include_ipv6 = bool(include_ipv6)
        self._lock = threading.Lock()
        self._subscriptions: list[Any] = []
        self._gateway_mac: Optional[str] = None
        self._gateway_link_local: Optional[str] = None

    @property
    def gateway_link_local(self) -> Optional[str]:
        """Link-local address of the router learned from RA, if any."""
        with self._lock:
            return self._gateway_link_local

    # Lifecycle ----------------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._subscriptions:
                return
        subscriptions = [
            self._bus.subscribe(kind, self._handle) for kind in self._KINDS
        ]
        with self._lock:
            self._subscriptions = subscriptions

    def stop(self) -> None:
        with self._lock:
            subscriptions, self._subscriptions = self._subscriptions, []
        for subscription in subscriptions:
            subscription.cancel()

    # Dispatch -----------------------------------------------------------------

    def _handle(self, frame: PacketFrame) -> None:
        try:
            if frame.arp is not None:
                self._on_arp(frame)
            elif frame.dhcp is not None:
                self._on_dhcp(frame)
            elif frame.dns is not None:
                self._on_mdns(frame)
            elif frame.ssdp is not None:
                self._on_ssdp(frame)
            elif frame.ndp is not None:
                self._on_ndp(frame)
        except Exception:  # never let one bad frame escape the bus thread
            logger.debug("discovery dropped frame", exc_info=True)

    def _accept_mac(self, mac: Any) -> Optional[str]:
        usable = _usable_mac(mac)
        if usable is None or usable == self._bus.local_mac:
            return None
        with self._lock:
            if usable == self._gateway_mac:
                return None
        return usable

    def _observe(self, mac: str, addresses=(), **kwargs: Any) -> None:
        self._registry.observe(
            HostObservation(mac=mac, addresses=tuple(addresses), **kwargs)
        )

    # Protocol handlers --------------------------------------------------------

    def _on_arp(self, frame: PacketFrame) -> None:
        arp = frame.arp
        mac = self._accept_mac(arp.sender_mac)
        address = _host_address(arp.sender_ip)
        if mac is None or address is None:
            return
        self._observe(mac, (address,))

    def _on_dhcp(self, frame: PacketFrame) -> None:
        msg = frame.dhcp
        mac = self._accept_mac(msg.client_mac)
        if mac is None:
            return
        fingerprint = HostFingerprint(
            dhcp_option_55=msg.option_55,
            dhcp_max_message_size=msg.max_message_size,
            dhcp_vendor_class=msg.vendor_class,
            dhcp_client_id_hash=msg.client_id_hash,
        )
        name = msg.hostname or None
        self._observe(
            mac,
            name=name,
            name_source=NameSource.DHCP if name else None,
            fingerprint=fingerprint,
        )

    def _on_mdns(self, frame: PacketFrame) -> None:
        mac = self._accept_mac(frame.ethernet.src_mac)
        if mac is None:
            return
        addresses: list[HostAddress] = []
        services: list[str] = []
        name: Optional[str] = None
        for record in frame.dns.answers:
            if record.rtype in (_RTYPE_A, _RTYPE_AAAA):
                if record.rtype == _RTYPE_AAAA and not self._include_ipv6:
                    continue
                address = _host_address(record.value)
                if address is not None:
                    addresses.append(address)
            elif record.rtype == _RTYPE_PTR:
                if record.name.startswith("_"):
                    services.append(record.name.rstrip("."))
            elif record.rtype == _RTYPE_SRV and isinstance(record.value, tuple):
                target = str(record.value[-1])
                if name is None:
                    name = _first_label(target)
                instance, _, service = record.name.partition(".")
                if service.startswith("_"):
                    services.append(service.rstrip("."))
        if not addresses and not services and name is None:
            return
        fingerprint = HostFingerprint(mdns_services=tuple(services)) if services else None
        self._observe(
            mac,
            addresses,
            name=name,
            name_source=NameSource.MDNS if name else None,
            fingerprint=fingerprint,
        )

    def _on_ssdp(self, frame: PacketFrame) -> None:
        mac = self._accept_mac(frame.ethernet.src_mac)
        if mac is None:
            return
        if frame.ipv4 is not None:
            source = frame.ipv4.src_ip
        elif frame.ipv6 is not None:
            source = frame.ipv6.src_ip
        else:
            return
        address = _host_address(source)
        if address is None:
            return
        self._observe(mac, (address,))

    def _on_ndp(self, frame: PacketFrame) -> None:
        msg = frame.ndp
        if msg.kind == "ra":
            self._learn_gateway(frame, msg)
            return
        if not self._include_ipv6:
            return
        mac = self._accept_mac(msg.src_mac or frame.ethernet.src_mac)
        if mac is None:
            return
        if msg.kind == "na":
            address = _host_address(msg.target_ip)
        elif msg.kind == "ns":
            address = _host_address(msg.src_ip)
        else:
            return
        if address is None or address.family != 6:
            return
        self._observe(mac, (address,))

    def _learn_gateway(self, frame: PacketFrame, msg: Any) -> None:
        if msg.router_lifetime <= 0:
            return
        source = _usable_ip(msg.src_ip)
        if source is None or source.version != 6 or not source.is_link_local:
            return
        mac = _usable_mac(msg.src_mac or frame.ethernet.src_mac)
        with self._lock:
            self._gateway_link_local = str(source)
            self._gateway_mac = mac

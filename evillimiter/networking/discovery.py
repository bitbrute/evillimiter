"""Passive, continuous host discovery from bus frames.

``DiscoveryEngine`` subscribes to ARP, DHCP, mDNS, SSDP and NDP frames and
translates them into ``HostObservation`` values for the ``HostRegistry``.  It
never sends packets, opens sockets, or runs commands; bus callbacks only do
parsing-free bookkeeping and one registry ``observe`` call.

Address claims are accepted only when the sender claims its own address: an
ARP sender MAC must match the Ethernet source, and mDNS/SSDP addresses must
equal the frame's IP source.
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
    normalize_mac,
)
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import PacketFrame, PacketKind
from evillimiter.networking.policy_model import HostAddress

logger = logging.getLogger(__name__)

_RTYPE_A = 1
_RTYPE_PTR = 12
_RTYPE_TXT = 16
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
    try:
        canonical = normalize_mac(mac)
    except (TypeError, ValueError):
        return None
    octets = bytes.fromhex(canonical.replace(":", ""))
    if octets == bytes(6) or octets[0] & 1:  # zero, or group bit (multicast/broadcast)
        return None
    return canonical


def _frame_source(frame: PacketFrame) -> Optional[str]:
    if frame.ipv4 is not None:
        return frame.ipv4.src_ip
    if frame.ipv6 is not None:
        return frame.ipv6.src_ip
    return None


def _first_label(name: str) -> Optional[str]:
    label = name.rstrip(".").split(".", 1)[0]
    return label or None


def _service_of(owner: str) -> Optional[str]:
    """Return the service type of a DNS-SD owner name.

    ``Living.Room._ipp._tcp.local`` -> ``_ipp._tcp.local``; instance names may
    contain dots, so the service starts at the first ``_`` label.
    """
    labels = owner.rstrip(".").split(".")
    for index, label in enumerate(labels):
        if label.startswith("_"):
            return ".".join(labels[index:])
    return None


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
        self._lock = threading.RLock()
        self._started = False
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
            if self._started:
                return
            self._started = True
            subscriptions: list[Any] = []
            try:
                for kind in self._KINDS:
                    subscriptions.append(self._bus.subscribe(kind, self._handle))
            except Exception:
                for subscription in subscriptions:
                    subscription.cancel()
                self._started = False
                raise
            self._subscriptions = subscriptions

    def stop(self) -> None:
        with self._lock:
            subscriptions, self._subscriptions = self._subscriptions, []
            self._started = False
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
        except Exception:  # isolate bus thread from registry/parser bugs
            logger.warning("discovery frame handling failed", exc_info=True)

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
        # The claim must come from the NIC that sent it.
        if _usable_mac(arp.sender_mac) != _usable_mac(frame.ethernet.src_mac):
            return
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
        source = _frame_source(frame)
        addresses: list[HostAddress] = []
        services: list[str] = []
        name: Optional[str] = None
        for record in frame.dns.answers:
            if record.rtype in (_RTYPE_A, _RTYPE_AAAA):
                if record.rtype == _RTYPE_AAAA and not self._include_ipv6:
                    continue
                address = _host_address(record.value)
                # Only accept an address the sender announces for itself.
                if address is not None and address.address == source:
                    addresses.append(address)
            elif record.rtype == _RTYPE_PTR:
                service = _service_of(record.name)
                if service is not None:
                    services.append(service)
            elif record.rtype == _RTYPE_SRV:
                if isinstance(record.value, tuple) and len(record.value) == 4:
                    if name is None:
                        name = _first_label(str(record.value[-1]))
                    service = _service_of(record.name)
                    if service is not None:
                        services.append(service)
            elif record.rtype == _RTYPE_TXT:
                service = _service_of(record.name)
                if service is not None:
                    services.append(service)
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
        address = _host_address(_frame_source(frame))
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
            if mac is not None:  # keep the previously learned MAC on a bad RA
                self._gateway_mac = mac

"""Pure, bounded packet parsers for the packet-bus hot path.

All public ``parse_*`` functions accept ``bytes``-like input and return ``None``
for malformed or truncated data instead of raising.  No Scapy, socket, or I/O
dependencies are used here.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional, Union

BytesLike = Union[bytes, bytearray, memoryview]

# Bound repeated encapsulation so a hostile frame cannot make parsing unbounded.
MAX_VLAN_TAGS = 8
MAX_IPV6_EXTENSION_HEADERS = 8

_VLAN_TPIDS = frozenset({0x8100, 0x88A8, 0x9100})
_IPV6_GENERIC_EXTENSIONS = frozenset({0, 43, 60})
_IPV6_FRAGMENT_HEADER = 44
_IPV6_AH_HEADER = 51
_MAC_RE = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
_PARSE_ERRORS = (IndexError, TypeError, ValueError, OverflowError, BufferError)


@dataclass(frozen=True)
class EthernetFrame:
    src_mac: str
    dst_mac: str
    ethertype: int
    vlan_ids: tuple[int, ...]
    payload: bytes
    wire_len: int


@dataclass(frozen=True)
class ArpMessage:
    op: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass(frozen=True)
class IPv4Packet:
    src_ip: str
    dst_ip: str
    protocol: int
    ttl: int
    total_length: int
    header_length: int
    payload: bytes
    src_ip_int: int
    dst_ip_int: int
    fragment_offset: int = 0


@dataclass(frozen=True)
class IPv6Packet:
    src_ip: str
    dst_ip: str
    next_header: int
    payload_length: int
    payload: bytes
    src_ip_int: int
    dst_ip_int: int
    is_fragment: bool = False


@dataclass(frozen=True)
class UDPDatagram:
    src_port: int
    dst_port: int
    payload: bytes


def _as_bytes(data: object) -> Optional[bytes]:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        try:
            return bytes(data)
        except (TypeError, ValueError, BufferError):
            return None
    return None


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in raw)


def parse_ethernet(data: BytesLike) -> Optional[EthernetFrame]:
    """Parse Ethernet II with zero or more 802.1Q/802.1ad VLAN tags."""
    raw = _as_bytes(data)
    if raw is None or len(raw) < 14:
        return None
    try:
        dst_mac = _format_mac(raw[0:6])
        src_mac = _format_mac(raw[6:12])
        ethertype = int.from_bytes(raw[12:14], "big")
        offset = 14
        vlan_ids: list[int] = []

        while ethertype in _VLAN_TPIDS:
            if len(vlan_ids) >= MAX_VLAN_TAGS or len(raw) < offset + 4:
                return None
            tci = int.from_bytes(raw[offset : offset + 2], "big")
            vlan_ids.append(tci & 0x0FFF)
            ethertype = int.from_bytes(raw[offset + 2 : offset + 4], "big")
            offset += 4

        return EthernetFrame(
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            vlan_ids=tuple(vlan_ids),
            payload=raw[offset:],
            wire_len=len(raw),
        )
    except _PARSE_ERRORS:
        return None


def parse_arp(payload: BytesLike) -> Optional[ArpMessage]:
    """Parse an Ethernet/IPv4 ARP request or reply."""
    raw = _as_bytes(payload)
    if raw is None or len(raw) < 28:
        return None
    try:
        if int.from_bytes(raw[0:2], "big") != 1:  # htype Ethernet
            return None
        if int.from_bytes(raw[2:4], "big") != 0x0800:  # ptype IPv4
            return None
        if raw[4] != 6 or raw[5] != 4:  # hlen MAC, plen IPv4
            return None
        op = int.from_bytes(raw[6:8], "big")
        if op not in (1, 2):
            return None

        return ArpMessage(
            op=op,
            sender_mac=_format_mac(raw[8:14]),
            sender_ip=str(ipaddress.IPv4Address(raw[14:18])),
            target_mac=_format_mac(raw[18:24]),
            target_ip=str(ipaddress.IPv4Address(raw[24:28])),
        )
    except _PARSE_ERRORS:
        return None


def parse_ipv4(payload: BytesLike) -> Optional[IPv4Packet]:
    """Parse an IPv4 packet, preserving its raw 13-bit fragment offset."""
    raw = _as_bytes(payload)
    if raw is None or len(raw) < 20:
        return None
    try:
        version = raw[0] >> 4
        ihl = raw[0] & 0x0F
        if version != 4 or ihl < 5:
            return None

        header_length = ihl * 4
        if header_length > len(raw):
            return None

        total_length = int.from_bytes(raw[2:4], "big")
        if total_length < header_length or total_length > len(raw):
            return None

        flags_and_fragment = int.from_bytes(raw[6:8], "big")
        fragment_offset = flags_and_fragment & 0x1FFF

        src_ip_int = int.from_bytes(raw[12:16], "big")
        dst_ip_int = int.from_bytes(raw[16:20], "big")

        return IPv4Packet(
            src_ip=str(ipaddress.IPv4Address(src_ip_int)),
            dst_ip=str(ipaddress.IPv4Address(dst_ip_int)),
            protocol=raw[9],
            ttl=raw[8],
            total_length=total_length,
            header_length=header_length,
            payload=raw[header_length:total_length],
            src_ip_int=src_ip_int,
            dst_ip_int=dst_ip_int,
            fragment_offset=fragment_offset,
        )
    except _PARSE_ERRORS:
        return None


def parse_ipv6(payload: BytesLike) -> Optional[IPv6Packet]:
    """Parse IPv6 with a bounded extension-header walk and fragment marking."""
    raw = _as_bytes(payload)
    if raw is None or len(raw) < 40:
        return None
    try:
        version = raw[0] >> 4
        if version != 6:
            return None

        payload_length = int.from_bytes(raw[4:6], "big")
        payload_end = 40 + payload_length
        if payload_end > len(raw):
            return None

        src_ip_int = int.from_bytes(raw[8:24], "big")
        dst_ip_int = int.from_bytes(raw[24:40], "big")

        next_header = raw[6]
        offset = 40
        extension_count = 0
        is_fragment = False

        while True:
            if next_header in _IPV6_GENERIC_EXTENSIONS:
                if offset + 2 > payload_end:
                    return None
                extension_length = (raw[offset + 1] + 1) * 8
                if offset + extension_length > payload_end:
                    return None
                next_header = raw[offset]
                offset += extension_length
                extension_count += 1
                if extension_count > MAX_IPV6_EXTENSION_HEADERS:
                    return None
                continue

            if next_header == _IPV6_FRAGMENT_HEADER:
                if offset + 8 > payload_end:
                    return None
                is_fragment = True
                next_header = raw[offset]
                offset += 8
                # Stop walking on a Fragment header; upper-layer parsing of a
                # fragment is unsafe until reassembly (non-first especially).
                break

            if next_header == _IPV6_AH_HEADER:
                if offset + 2 > payload_end:
                    return None
                extension_length = (raw[offset + 1] + 2) * 4
                if extension_length < 8 or offset + extension_length > payload_end:
                    return None
                next_header = raw[offset]
                offset += extension_length
                extension_count += 1
                if extension_count > MAX_IPV6_EXTENSION_HEADERS:
                    return None
                continue

            break

        return IPv6Packet(
            src_ip=str(ipaddress.IPv6Address(src_ip_int)),
            dst_ip=str(ipaddress.IPv6Address(dst_ip_int)),
            next_header=next_header,
            payload_length=payload_length,
            payload=raw[offset:payload_end],
            src_ip_int=src_ip_int,
            dst_ip_int=dst_ip_int,
            is_fragment=is_fragment,
        )
    except _PARSE_ERRORS:
        return None


def parse_udp(payload: BytesLike) -> Optional[UDPDatagram]:
    """Parse a UDP datagram and bound its payload to the UDP length field."""
    raw = _as_bytes(payload)
    if raw is None or len(raw) < 8:
        return None
    try:
        length = int.from_bytes(raw[4:6], "big")
        if length < 8 or length > len(raw):
            return None
        return UDPDatagram(
            src_port=int.from_bytes(raw[0:2], "big"),
            dst_port=int.from_bytes(raw[2:4], "big"),
            payload=raw[8:length],
        )
    except _PARSE_ERRORS:
        return None


def mac_int(mac: str) -> int:
    """Convert a canonical colon-separated MAC string to a 48-bit integer."""
    if not isinstance(mac, str) or _MAC_RE.fullmatch(mac) is None:
        raise ValueError(f"invalid MAC address: {mac!r}")
    return int(mac.replace(":", ""), 16)


def ip_int(ip: str) -> int:
    """Convert an IPv4 or IPv6 address string to its network-order integer."""
    if not isinstance(ip, str):
        raise ValueError(f"invalid IP address: {ip!r}")
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {ip!r}") from exc
    if getattr(address, "scope_id", None) is not None:
        raise ValueError(f"invalid IP address: {ip!r}")
    return int(address)

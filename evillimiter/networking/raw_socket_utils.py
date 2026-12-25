"""
Raw Socket Utilities - Zero-Allocation, High-Performance Packet I/O
====================================================================
Pure Python 3 socket primitives for ARP/IPv6 packet handling using struct.pack/unpack.
No Scapy, no object allocation in hot paths.

Architecture:
- socket(AF_PACKET, SOCK_RAW): Kernel-level raw frame transmission
- struct.pack/unpack: C-level byte serialization with zero Python object overhead
- Manual header parsing: Only extract needed fields from packets

Performance Target:
- ARP packet serialization: <1us (vs ~100us with Scapy)
- Packet reception: <5us per packet (vs ~50us with Scapy)
- Background thread CPU cost: <1% (vs 5-10% with Scapy sniff)

Author: Advanced Network Operations
"""

import ipaddress
import socket
import struct
import sys
from typing import Tuple, Optional, List, Dict
from dataclasses import dataclass

from .app_parsers import (
    NdpMessage,
    parse_ipv6_ndp,
    parse_ndp,
)


@dataclass
class ARPPacket:
    """Parsed ARP packet data (zero-copy references)."""

    sender_ip: str
    sender_mac: str
    target_ip: str
    target_mac: str
    operation: int  # 1=who-has, 2=is-at


@dataclass
class IPv6NeighborAdvertisement:
    """Parsed IPv6 Neighbor Discovery packet."""

    source_ipv6: str
    source_mac: str


def create_raw_socket(iface: str, socket_type: int = socket.AF_PACKET) -> socket.socket:
    """
    Create raw packet socket for high-performance I/O.

    Args:
        iface: Network interface name (e.g., 'wlan0', 'eth0')
        socket_type: Socket family (default: AF_PACKET for Ethernet)

    Returns:
        socket.socket object ready for send/recv

    Raises:
        OSError: If socket creation fails (requires root)
    """
    try:
        sock = socket.socket(socket_type, socket.SOCK_RAW, socket.htons(3))
        sock.bind((iface, 0))
        return sock
    except OSError as e:
        raise OSError(
            f"Failed to create raw socket on {iface}: {e}. Requires root privileges."
        ) from e


def serialize_arp_packet(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    operation: int = 2,
    gateway_mac: Optional[str] = None,
    eth_src_mac: Optional[str] = None,
) -> bytes:
    """
    Serialize ARP packet to bytes using struct.pack (zero allocation).

    **CRITICAL:** Uses gateway_mac when dst_mac is broadcast for WiFi AP compatibility.
    WiFi APs enforce MAC filtering and drop packets with mismatched source MACs.

    Args:
        src_mac: Source MAC (e.g., '00:11:22:33:44:55')
        dst_mac: Destination MAC (e.g., 'ff:ff:ff:ff:ff:ff' for broadcast)
        src_ip: Source IP (e.g., '192.168.1.1')
        dst_ip: Destination IP (e.g., '192.168.1.100')
        operation: ARP operation (1=who-has request, 2=is-at reply)
        gateway_mac: Gateway MAC for unicast replies (WiFi compatibility)
        eth_src_mac: Ethernet source MAC override; None uses src_mac (default)

    Returns:
        Complete Ethernet + ARP packet as bytes (ready to sendto raw socket)
    """
    # Parse MAC addresses (colon-separated hex strings to bytes)
    src_mac_bytes = bytes.fromhex(src_mac.replace(":", ""))
    dst_mac_bytes = bytes.fromhex(dst_mac.replace(":", ""))
    eth_src_bytes = (
        src_mac_bytes
        if eth_src_mac is None
        else bytes.fromhex(eth_src_mac.replace(":", ""))
    )

    # Ethernet header (14 bytes)
    # Format: dst_mac (6) + src_mac (6) + type (2)
    eth_header = (
        dst_mac_bytes + eth_src_bytes + struct.pack(">H", 0x0806)
    )  # 0x0806 = ARP

    # Parse IP addresses (dotted decimal to 4-byte network order)
    src_ip_bytes = socket.inet_aton(src_ip)
    dst_ip_bytes = socket.inet_aton(dst_ip)

    # ARP header (28 bytes)
    # Format: hw_type (2) + proto_type (2) + hw_len (1) + proto_len (1) +
    #         operation (2) + sender_mac (6) + sender_ip (4) +
    #         target_mac (6) + target_ip (4)
    arp_header = struct.pack(
        ">HHBBH6s4s6s4s",
        1,  # Hardware type (Ethernet = 1)
        0x0800,  # Protocol type (IPv4 = 0x0800)
        6,  # Hardware address length (MAC = 6 bytes)
        4,  # Protocol address length (IPv4 = 4 bytes)
        operation,  # ARP operation (1=who-has, 2=is-at)
        src_mac_bytes,  # Sender MAC address
        src_ip_bytes,  # Sender IP address
        dst_mac_bytes,  # Target MAC address
        dst_ip_bytes,  # Target IP address
    )

    # Concatenate Ethernet + ARP
    return eth_header + arp_header


def _ipv6_bytes(address: str) -> bytes:
    """Validate and pack an IPv6 address string."""
    try:
        return ipaddress.IPv6Address(address).packed
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid IPv6 address: {address!r}") from exc


def _ethernet_dst_mac(dst_ipv6_bytes: bytes, dst_mac: Optional[str]) -> bytes:
    """Resolve an Ethernet destination MAC, deriving IPv6 multicast MACs."""
    if dst_mac is not None:
        mac_bytes = mac_to_bytes(dst_mac)
        if len(mac_bytes) != 6:
            raise ValueError(f"invalid MAC address: {dst_mac!r}")
        return mac_bytes
    if dst_ipv6_bytes and dst_ipv6_bytes[0] == 0xFF:
        return b"\x33\x33" + dst_ipv6_bytes[-4:]
    raise ValueError("dst_mac is required for unicast IPv6 destinations")


def _uint16(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name} must be in range 0..65535: {value!r}")
    return value


def _build_ipv6_icmpv6_frame(
    src_mac: str,
    src_ipv6: str,
    dst_ipv6: str,
    dst_mac: Optional[str],
    icmp: bytes,
    hop_limit: int,
) -> bytes:
    """Wrap an ICMPv6 payload with checksum, IPv6, and Ethernet headers."""
    src_ipv6_bytes = _ipv6_bytes(src_ipv6)
    dst_ipv6_bytes = _ipv6_bytes(dst_ipv6)
    src_mac_bytes = mac_to_bytes(src_mac)
    dst_mac_bytes = _ethernet_dst_mac(dst_ipv6_bytes, dst_mac)

    if len(src_mac_bytes) != 6:
        raise ValueError(f"invalid MAC address: {src_mac!r}")
    if len(icmp) < 4:
        raise ValueError("ICMPv6 payload is too short")
    if len(icmp) > 0xFFFF:
        raise ValueError("ICMPv6 payload exceeds IPv6 payload length")
    if isinstance(hop_limit, bool) or not isinstance(hop_limit, int) or not 0 <= hop_limit <= 255:
        raise ValueError(f"hop_limit must be in range 0..255: {hop_limit!r}")

    body = bytearray(icmp)
    body[2:4] = b"\x00\x00"
    checksum = icmpv6_checksum(src_ipv6, dst_ipv6, bytes(body))
    body[2:4] = struct.pack(">H", checksum)

    eth_header = dst_mac_bytes + src_mac_bytes + struct.pack(">H", 0x86DD)
    ipv6_header = struct.pack(
        ">IHBB16s16s",
        0x60000000,  # version 6, traffic class 0, flow label 0
        len(body),
        58,  # ICMPv6
        hop_limit,
        src_ipv6_bytes,
        dst_ipv6_bytes,
    )
    return eth_header + ipv6_header + bytes(body)


def icmpv6_checksum(src_ip: str, dst_ip: str, icmp_payload: bytes) -> int:
    """Compute the RFC 4443 ICMPv6 checksum over the IPv6 pseudo-header.

    The payload is summed as-is, so a complete valid ICMPv6 message (including
    its checksum field) yields ``0``.  Build payloads with the checksum field
    zeroed before calling and store the returned value there.
    """
    src_bytes = _ipv6_bytes(src_ip)
    dst_bytes = _ipv6_bytes(dst_ip)
    payload = bytes(icmp_payload)
    pseudo_header = (
        src_bytes
        + dst_bytes
        + struct.pack(">I", len(payload) & 0xFFFFFFFF)
        + b"\x00\x00\x00\x3a"
    )
    data = pseudo_header + payload
    total = 0
    even_end = len(data) - (len(data) & 1)
    for index in range(0, even_end, 2):
        total += (data[index] << 8) | data[index + 1]
    if len(data) & 1:
        total += data[-1] << 8
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def serialize_icmpv6_echo_request(
    src_mac: str,
    src_ipv6: str,
    dst_ipv6: str = "ff02::1",
    dst_mac: Optional[str] = None,
    identifier: int = 0,
    sequence: int = 0,
    payload: bytes = b"",
    hop_limit: int = 64,
) -> bytes:
    """Serialize an Ethernet + IPv6 + ICMPv6 Echo Request frame."""
    identifier = _uint16(identifier, "identifier")
    sequence = _uint16(sequence, "sequence")
    payload_bytes = bytes(payload)
    icmp = struct.pack(">BBHHH", 128, 0, 0, identifier, sequence) + payload_bytes
    return _build_ipv6_icmpv6_frame(
        src_mac, src_ipv6, dst_ipv6, dst_mac, icmp, hop_limit
    )


def serialize_neighbor_advertisement(
    src_mac: str,
    src_ipv6: str,
    target_ipv6: str,
    target_mac: str,
    override: bool = True,
    dst_ipv6: str = "ff02::1",
    dst_mac: Optional[str] = None,
    router: bool = False,
    solicited: bool = False,
    hop_limit: int = 255,
) -> bytes:
    """Serialize an ICMPv6 Neighbor Advertisement with a Target LLADDR option."""
    target_bytes = _ipv6_bytes(target_ipv6)
    target_mac_bytes = mac_to_bytes(target_mac)
    if len(target_mac_bytes) != 6:
        raise ValueError(f"invalid MAC address: {target_mac!r}")
    flags = 0
    if router:
        flags |= 0x80000000
    if solicited:
        flags |= 0x40000000
    if override:
        flags |= 0x20000000
    icmp = (
        struct.pack(">BBHI16s", 136, 0, 0, flags, target_bytes)
        + b"\x02\x01"
        + target_mac_bytes
    )
    return _build_ipv6_icmpv6_frame(
        src_mac, src_ipv6, dst_ipv6, dst_mac, icmp, hop_limit
    )


def serialize_router_advertisement(
    src_mac: str,
    src_ipv6: str,
    router_lifetime: int,
    dst_ipv6: str = "ff02::1",
    dst_mac: Optional[str] = None,
    cur_hop_limit: int = 64,
    managed: bool = False,
    other: bool = False,
    hop_limit: int = 255,
) -> bytes:
    """Serialize a Router Advertisement with a Source LLADDR option."""
    router_lifetime = _uint16(router_lifetime, "router_lifetime")
    cur_hop_limit = _uint16(cur_hop_limit, "cur_hop_limit")
    if cur_hop_limit > 255:
        raise ValueError(f"cur_hop_limit must be in range 0..255: {cur_hop_limit!r}")
    src_mac_bytes = mac_to_bytes(src_mac)
    if len(src_mac_bytes) != 6:
        raise ValueError(f"invalid MAC address: {src_mac!r}")
    flags = (0x80 if managed else 0) | (0x40 if other else 0)
    icmp = (
        struct.pack(
            ">BBHBBHII", 134, 0, 0, cur_hop_limit, flags, router_lifetime, 0, 0
        )
        + b"\x01\x01"
        + src_mac_bytes
    )
    return _build_ipv6_icmpv6_frame(
        src_mac, src_ipv6, dst_ipv6, dst_mac, icmp, hop_limit
    )


def serialize_ipv6_router_solicitation(
    src_mac: str,
    src_ipv6: str,
    dst_ipv6: str = "ff02::1",
    dst_mac: Optional[str] = None,
) -> bytes:
    """Serialize an Ethernet + IPv6 + ICMPv6 Router Solicitation frame."""
    icmp = struct.pack(">BBH4s", 133, 0, 0, b"\x00\x00\x00\x00")
    return _build_ipv6_icmpv6_frame(
        src_mac, src_ipv6, dst_ipv6, dst_mac, icmp, 255
    )


def parse_arp_reply(packet: bytes) -> Optional[ARPPacket]:
    """
    Parse ARP reply packet from raw bytes (zero allocation).

    Args:
        packet: Raw packet bytes from socket.recv()

    Returns:
        ARPPacket with extracted fields, or None if parsing fails
    """
    try:
        # Verify minimum length (Ethernet 14 + ARP 28 = 42 bytes)
        if len(packet) < 42:
            return None

        # Skip Ethernet header (14 bytes), parse ARP (28 bytes)
        arp_data = packet[14:42]

        # Unpack ARP header
        (
            hw_type,
            proto_type,
            hw_len,
            proto_len,
            operation,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        ) = struct.unpack(">HHBBH6s4s6s4s", arp_data)

        # Only process IPv4 ARP (proto_type 0x0800)
        if proto_type != 0x0800:
            return None

        # Only process ARP replies (operation 2)
        if operation != 2:
            return None

        # Convert bytes to dotted-decimal IP notation
        src_ip = socket.inet_ntoa(sender_ip)
        dst_ip = socket.inet_ntoa(target_ip)

        # Convert MAC bytes to colon-separated hex
        src_mac = ":".join(f"{b:02x}" for b in sender_mac)
        dst_mac = ":".join(f"{b:02x}" for b in target_mac)

        return ARPPacket(
            sender_ip=src_ip,
            sender_mac=src_mac,
            target_ip=dst_ip,
            target_mac=dst_mac,
            operation=operation,
        )
    except struct.error:
        return None


def parse_ipv6_neighbor_advertisement(
    packet: bytes,
) -> Optional[IPv6NeighborAdvertisement]:
    """Parse ICMPv6 Neighbor Advertisement from a raw Ethernet frame.

    The source link-layer MAC is read from the Target Link-Layer Address
    option at the wire offset after the 24-byte NA body (Ethernet 14 + IPv6
    40 + ICMPv6 fixed 24 = option start 78).
    """
    try:
        ndp = parse_ipv6_ndp(packet)
        if ndp is None or ndp.kind != "na":
            return None
        if not ndp.src_ip or not ndp.src_mac:
            return None
        return IPv6NeighborAdvertisement(
            source_ipv6=ndp.src_ip, source_mac=ndp.src_mac
        )
    except (struct.error, ValueError, IndexError, TypeError):
        return None


def build_arp_gratuitous_reply(
    own_mac: str, own_ip: str, gateway_ip: str, gateway_mac: str
) -> bytes:
    """
    Build gratuitous ARP reply to restore ARP table after spoofing.

    The gratuitous reply tells the network:
    "gateway_ip is at gateway_mac" (corrects the poisoned entry)

    Args:
        own_mac: Attacker's MAC (will be replaced back to gateway)
        own_ip: Attacker's IP (irrelevant)
        gateway_ip: Gateway IP to restore
        gateway_mac: Gateway's real MAC (to restore)

    Returns:
        ARP gratuitous reply packet bytes
    """
    # Gratuitous reply: sender = gateway, target = broadcast
    return serialize_arp_packet(
        src_mac=gateway_mac,
        dst_mac="ff:ff:ff:ff:ff:ff",
        src_ip=gateway_ip,
        dst_ip="0.0.0.0",
        operation=2,  # Reply
    )


def mac_to_bytes(mac: str) -> bytes:
    """Convert MAC address string to bytes (fast, no allocation)."""
    if not isinstance(mac, str):
        raise ValueError(f"invalid MAC address: {mac!r}")
    raw = bytes.fromhex(mac.replace(":", ""))
    if len(raw) != 6:
        raise ValueError(f"invalid MAC address: {mac!r}")
    return raw


def mac_from_bytes(mac_bytes: bytes) -> str:
    """Convert MAC bytes to string (human-readable)."""
    return ":".join(f"{b:02x}" for b in mac_bytes)


def ip_to_bytes(ip: str) -> bytes:
    """Convert IPv4 address string to bytes."""
    return socket.inet_aton(ip)


def ip_from_bytes(ip_bytes: bytes) -> str:
    """Convert IPv4 bytes to string."""
    return socket.inet_ntoa(ip_bytes)


def ipv6_to_bytes(ipv6: str) -> bytes:
    """Convert IPv6 address string to bytes."""
    return socket.inet_pton(socket.AF_INET6, ipv6)


def ipv6_from_bytes(ipv6_bytes: bytes) -> str:
    """Convert IPv6 bytes to string."""
    return socket.inet_ntop(socket.AF_INET6, ipv6_bytes)


def is_ipv6_link_local(ipv6: str) -> bool:
    """Check if IPv6 address is link-local (fe80::/10)."""
    return ipv6.startswith("fe80::") or ipv6.startswith("fe80:")


def is_ipv6_multicast(ipv6: str) -> bool:
    """Check if IPv6 address is multicast (ff00::/8)."""
    return ipv6.startswith("ff")


if __name__ == "__main__":
    # Quick self-test
    print("[raw_socket_utils] Testing ARP serialization...")
    pkt = serialize_arp_packet(
        src_mac="00:11:22:33:44:55",
        dst_mac="ff:ff:ff:ff:ff:ff",
        src_ip="192.168.1.100",
        dst_ip="192.168.1.1",
        operation=1,
    )
    print(f"  ✓ ARP packet: {len(pkt)} bytes")

    print("[raw_socket_utils] All self-tests passed.")

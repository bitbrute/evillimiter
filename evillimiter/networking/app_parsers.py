"""Pure, bounded parsers for DHCP, DNS/mDNS, SSDP, and IPv6 NDP.

Every public ``parse_*`` function accepts bytes-like input and returns ``None``
for malformed or truncated data.  No socket, subprocess, or filesystem I/O is
performed here, so these parsers are safe on the packet-bus hot path.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from dataclasses import dataclass
from typing import Optional, Union

BytesLike = Union[bytes, bytearray, memoryview]

MAX_DNS_POINTERS = 16
MAX_DNS_NAME_LENGTH = 255
MAX_DNS_RECORDS = 4096
MAX_NDP_OPTIONS = 32

_BOOTP_MIN_LEN = 236
_DHCP_MIN_LEN = 240
_DHCP_COOKIE = b"\x63\x82\x53\x63"
_DNS_HEADER_LEN = 12
_PARSE_ERRORS = (IndexError, TypeError, ValueError, OverflowError, BufferError, struct.error)

_RTYPE_A = 1
_RTYPE_NS = 2
_RTYPE_CNAME = 5
_RTYPE_PTR = 12
_RTYPE_MX = 15
_RTYPE_TXT = 16
_RTYPE_AAAA = 28
_RTYPE_SRV = 33


@dataclass(frozen=True)
class DhcpMessage:
    client_mac: str
    message_type: int
    hostname: Optional[str]
    option_55: tuple[int, ...]
    max_message_size: Optional[int]
    vendor_class: Optional[str]
    client_id_hash: Optional[str]


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    qtype: int
    qclass: int


@dataclass(frozen=True)
class DnsRecord:
    name: str
    rtype: int
    ttl: int
    value: object


@dataclass(frozen=True)
class DnsMessage:
    txid: int
    is_response: bool
    questions: tuple[DnsQuestion, ...]
    answers: tuple[DnsRecord, ...]


@dataclass(frozen=True)
class SsdpMessage:
    is_response: bool
    location: Optional[str] = None
    server: Optional[str] = None
    usn: Optional[str] = None
    st: Optional[str] = None
    nt: Optional[str] = None


@dataclass(frozen=True)
class NdpMessage:
    kind: str
    src_mac: Optional[str]
    src_ip: Optional[str]
    target_ip: Optional[str]
    router_lifetime: int = 0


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


# ---------------------------------------------------------------------------
# DHCP
# ---------------------------------------------------------------------------


def parse_dhcp(udp_payload: BytesLike) -> Optional[DhcpMessage]:
    """Parse a DHCP/BOOTP datagram from a UDP payload.

    Returns ``None`` for truncated headers, a missing DHCP magic cookie,
    malformed option lengths, or invalid hardware address lengths.
    """
    raw = _as_bytes(udp_payload)
    if raw is None or len(raw) < _DHCP_MIN_LEN:
        return None
    try:
        htype = raw[1]
        hlen = raw[2]
        if htype != 1 or hlen < 1 or hlen > 16:
            return None
        if raw[_BOOTP_MIN_LEN:_DHCP_MIN_LEN] != _DHCP_COOKIE:
            return None

        client_mac = _format_mac(raw[28 : 28 + hlen])
        message_type = 0
        hostname: Optional[str] = None
        option_55: tuple[int, ...] = ()
        max_message_size: Optional[int] = None
        vendor_class: Optional[str] = None
        client_id_hash: Optional[str] = None

        offset = _DHCP_MIN_LEN
        end = len(raw)
        while offset < end:
            option = raw[offset]
            offset += 1
            if option == 0:  # pad
                continue
            if option == 255:  # end
                break
            if offset >= end:
                return None
            length = raw[offset]
            offset += 1
            if offset + length > end:
                return None
            value = raw[offset : offset + length]
            offset += length

            if option == 53:
                if length != 1:
                    return None
                message_type = value[0]
            elif option == 12:
                hostname = value.rstrip(b"\x00").decode("utf-8", errors="replace")
            elif option == 55:
                option_55 = tuple(value)
            elif option == 57:
                if length != 2:
                    return None
                max_message_size = int.from_bytes(value, "big")
            elif option == 60:
                vendor_class = value.rstrip(b"\x00").decode("utf-8", errors="replace")
            elif option == 61:
                client_id_hash = (
                    hashlib.sha256(value).hexdigest() if length else None
                )

        return DhcpMessage(
            client_mac=client_mac,
            message_type=message_type,
            hostname=hostname,
            option_55=option_55,
            max_message_size=max_message_size,
            vendor_class=vendor_class,
            client_id_hash=client_id_hash,
        )
    except _PARSE_ERRORS:
        return None


# ---------------------------------------------------------------------------
# DNS / mDNS
# ---------------------------------------------------------------------------


def _decode_dns_name(
    data: bytes, offset: int
) -> Optional[tuple[str, int]]:
    """Decode a DNS name with bounded compression-pointer following.

    Returns ``(name, next_offset)`` where ``next_offset`` is the position
    immediately after the name as stored at ``offset`` (not after any
    compression target).  Returns ``None`` on loops, truncation, reserved label
    bits, pointers beyond the packet, or overlong names.
    """
    if offset < 0 or offset >= len(data):
        return None
    labels: list[str] = []
    cursor = offset
    next_offset: Optional[int] = None
    visited: set[int] = set()
    pointers = 0
    name_wire_len = 0

    while True:
        if cursor < 0 or cursor >= len(data):
            return None
        if cursor in visited:
            return None
        visited.add(cursor)

        length = data[cursor]
        if length == 0:
            if next_offset is None:
                next_offset = cursor + 1
            name_wire_len += 1
            break
        if (length & 0xC0) == 0xC0:
            if cursor + 1 >= len(data):
                return None
            pointer = ((length & 0x3F) << 8) | data[cursor + 1]
            if next_offset is None:
                next_offset = cursor + 2
            pointers += 1
            if pointers > MAX_DNS_POINTERS:
                return None
            if pointer >= len(data):
                return None
            cursor = pointer
            continue
        if length & 0xC0:
            return None
        if length > 63:
            return None
        cursor += 1
        if cursor + length > len(data):
            return None
        label_bytes = data[cursor : cursor + length]
        labels.append(label_bytes.decode("utf-8", errors="replace"))
        name_wire_len += length + 1
        if name_wire_len > MAX_DNS_NAME_LENGTH:
            return None
        cursor += length

    if next_offset is None:
        return None
    return ".".join(labels), next_offset


def _decode_dns_rdata(
    data: bytes, rtype: int, start: int, end: int
) -> tuple[bool, object]:
    """Decode record rdata bounded to ``[start, end)``."""
    rdata = data[start:end]
    if rtype == _RTYPE_A:
        if end - start != 4:
            return False, None
        return True, str(ipaddress.IPv4Address(rdata))
    if rtype == _RTYPE_AAAA:
        if end - start != 16:
            return False, None
        return True, str(ipaddress.IPv6Address(rdata))
    if rtype in (_RTYPE_NS, _RTYPE_CNAME, _RTYPE_PTR):
        decoded = _decode_dns_name(data, start)
        if decoded is None:
            return False, None
        name, consumed = decoded
        if consumed > end:
            return False, None
        return True, name
    if rtype == _RTYPE_MX:
        if end - start < 3:
            return False, None
        preference = int.from_bytes(data[start : start + 2], "big")
        decoded = _decode_dns_name(data, start + 2)
        if decoded is None:
            return False, None
        exchange, consumed = decoded
        if consumed > end:
            return False, None
        return True, (preference, exchange)
    if rtype == _RTYPE_TXT:
        strings: list[str] = []
        cursor = start
        while cursor < end:
            length = data[cursor]
            cursor += 1
            if cursor + length > end:
                return False, None
            strings.append(
                data[cursor : cursor + length].decode("utf-8", errors="replace")
            )
            cursor += length
        return True, tuple(strings)
    if rtype == _RTYPE_SRV:
        if end - start < 7:
            return False, None
        priority, weight, port = struct.unpack(">HHH", data[start : start + 6])
        decoded = _decode_dns_name(data, start + 6)
        if decoded is None:
            return False, None
        target, consumed = decoded
        if consumed > end:
            return False, None
        return True, (priority, weight, port, target)
    # Unknown record types are exposed as raw rdata bytes.
    return True, bytes(rdata)


def parse_dns(udp_payload: BytesLike) -> Optional[DnsMessage]:
    """Parse a DNS or mDNS message.

    All questions and resource records (answer, authority, and additional
    sections) are returned in order.  Name decompression is bounded to
    ``MAX_DNS_POINTERS`` pointers and detects loops.
    """
    raw = _as_bytes(udp_payload)
    if raw is None or len(raw) < _DNS_HEADER_LEN:
        return None
    try:
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack(
            ">HHHHHH", raw[:_DNS_HEADER_LEN]
        )
        if qdcount > MAX_DNS_RECORDS or (ancount + nscount + arcount) > MAX_DNS_RECORDS:
            return None
        offset = _DNS_HEADER_LEN

        questions: list[DnsQuestion] = []
        for _ in range(qdcount):
            decoded = _decode_dns_name(raw, offset)
            if decoded is None:
                return None
            name, offset = decoded
            if offset + 4 > len(raw):
                return None
            qtype, qclass = struct.unpack(">HH", raw[offset : offset + 4])
            offset += 4
            questions.append(DnsQuestion(name=name, qtype=qtype, qclass=qclass))

        answers: list[DnsRecord] = []
        for _ in range(ancount + nscount + arcount):
            decoded = _decode_dns_name(raw, offset)
            if decoded is None:
                return None
            name, offset = decoded
            if offset + 10 > len(raw):
                return None
            rtype, _rclass, ttl, rdlength = struct.unpack(
                ">HHIH", raw[offset : offset + 10]
            )
            offset += 10
            rdata_end = offset + rdlength
            if rdata_end > len(raw):
                return None
            ok, value = _decode_dns_rdata(raw, rtype, offset, rdata_end)
            if not ok:
                return None
            answers.append(
                DnsRecord(name=name, rtype=rtype, ttl=ttl, value=value)
            )
            offset = rdata_end

        return DnsMessage(
            txid=txid,
            is_response=bool(flags & 0x8000),
            questions=tuple(questions),
            answers=tuple(answers),
        )
    except _PARSE_ERRORS:
        return None


# ---------------------------------------------------------------------------
# SSDP
# ---------------------------------------------------------------------------


def parse_ssdp(udp_payload: BytesLike) -> Optional[SsdpMessage]:
    """Parse an SSDP M-SEARCH/NOTIFY request or HTTP response.

    Only the start line and headers are decoded; any body bytes after the
    header terminator are ignored.  Header names are matched case-insensitively.
    """
    raw = _as_bytes(udp_payload)
    if raw is None or not raw:
        return None
    try:
        crlf_end = raw.find(b"\r\n\r\n")
        lf_end = raw.find(b"\n\n")
        ends = [end for end in (crlf_end, lf_end) if end >= 0]
        header_bytes = raw[: min(ends)] if ends else raw
        text = header_bytes.decode("latin-1")
        lines = text.replace("\r\n", "\n").split("\n")
        if not lines or not lines[0].strip():
            return None
        start_line = lines[0].strip()
        if start_line.startswith("HTTP/"):
            is_response = True
        elif " HTTP/" in start_line:
            is_response = False
        else:
            return None

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            if key:
                headers[key] = value.strip()

        return SsdpMessage(
            is_response=is_response,
            location=headers.get("location"),
            server=headers.get("server"),
            usn=headers.get("usn"),
            st=headers.get("st"),
            nt=headers.get("nt"),
        )
    except _PARSE_ERRORS:
        return None


# ---------------------------------------------------------------------------
# IPv6 Neighbor Discovery
# ---------------------------------------------------------------------------


def _find_ndp_option_mac(options: bytes, wanted_type: int) -> Optional[str]:
    """Walk NDP options; return MAC from the first matching option.

    Raises ``ValueError`` for a zero-length or truncated option so callers can
    treat the whole message as malformed.
    """
    offset = 0
    found: Optional[str] = None
    count = 0
    while offset < len(options):
        count += 1
        if count > MAX_NDP_OPTIONS:
            raise ValueError("too many NDP options")
        if offset + 2 > len(options):
            raise ValueError("truncated NDP option header")
        option_type = options[offset]
        length_units = options[offset + 1]
        if length_units == 0:
            raise ValueError("zero-length NDP option")
        option_len = length_units * 8
        if offset + option_len > len(options):
            raise ValueError("truncated NDP option")
        if option_type == wanted_type and found is None:
            found = _format_mac(options[offset + 2 : offset + 8])
        offset += option_len
    return found


def _parse_ndp_icmp(icmp: bytes, src_ip: Optional[str]) -> Optional[NdpMessage]:
    if len(icmp) < 4:
        return None
    icmp_type = icmp[0]
    code = icmp[1]
    if code != 0:
        return None

    if icmp_type == 136:  # Neighbor Advertisement
        if len(icmp) < 24:
            return None
        target_ip = str(ipaddress.IPv6Address(icmp[8:24]))
        src_mac = _find_ndp_option_mac(icmp[24:], 2)
        return NdpMessage(
            kind="na",
            src_mac=src_mac,
            src_ip=src_ip,
            target_ip=target_ip,
            router_lifetime=0,
        )

    if icmp_type == 135:  # Neighbor Solicitation
        if len(icmp) < 24:
            return None
        target_ip = str(ipaddress.IPv6Address(icmp[8:24]))
        src_mac = _find_ndp_option_mac(icmp[24:], 1)
        return NdpMessage(
            kind="ns",
            src_mac=src_mac,
            src_ip=src_ip,
            target_ip=target_ip,
            router_lifetime=0,
        )

    if icmp_type == 134:  # Router Advertisement
        if len(icmp) < 16:
            return None
        router_lifetime = int.from_bytes(icmp[6:8], "big")
        src_mac = _find_ndp_option_mac(icmp[16:], 1)
        return NdpMessage(
            kind="ra",
            src_mac=src_mac,
            src_ip=src_ip,
            target_ip=None,
            router_lifetime=router_lifetime,
        )

    return None


def _parse_ipv6_ndp_packet(raw: bytes) -> Optional[NdpMessage]:
    if len(raw) < 40:
        return None
    if raw[0] >> 4 != 6:
        return None
    payload_length = int.from_bytes(raw[4:6], "big")
    payload_end = 40 + payload_length
    if payload_end > len(raw):
        return None
    src_ip = str(ipaddress.IPv6Address(raw[8:24]))

    next_header = raw[6]
    offset = 40
    ext_count = 0
    while next_header in (0, 43, 60):
        ext_count += 1
        if ext_count > 8 or offset + 2 > payload_end:
            return None
        ext_len = (raw[offset + 1] + 1) * 8
        if offset + ext_len > payload_end:
            return None
        next_header = raw[offset]
        offset += ext_len
    if next_header != 58:  # ICMPv6
        return None
    if offset >= payload_end:
        return None
    return _parse_ndp_icmp(raw[offset:payload_end], src_ip)


def _ethernet_ipv6_offset(raw: bytes) -> Optional[int]:
    if len(raw) < 14:
        return None
    ethertype = int.from_bytes(raw[12:14], "big")
    offset = 14
    tags = 0
    while ethertype in (0x8100, 0x88A8, 0x9100):
        tags += 1
        if tags > 8 or offset + 4 > len(raw):
            return None
        ethertype = int.from_bytes(raw[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype != 0x86DD:
        return None
    return offset


def parse_ipv6_ndp(packet: BytesLike) -> Optional[NdpMessage]:
    """Parse an Ethernet frame (or raw IPv6 packet) carrying NDP."""
    raw = _as_bytes(packet)
    if raw is None:
        return None
    try:
        eth_offset = _ethernet_ipv6_offset(raw)
        if eth_offset is not None:
            return _parse_ipv6_ndp_packet(raw[eth_offset:])
        if len(raw) >= 40 and raw[0] >> 4 == 6:
            return _parse_ipv6_ndp_packet(raw)
        return None
    except _PARSE_ERRORS:
        return None


def parse_ndp(ipv6_payload: BytesLike) -> Optional[NdpMessage]:
    """Parse NDP (NA/RA/NS) from ICMPv6 payload, IPv6 packet, or Ethernet frame.

    When the input carries an IPv6 header, ``src_ip`` is populated from that
    header; for a bare ICMPv6 payload it is ``None``.  RA messages expose the
    router lifetime and the source link-layer MAC option.
    """
    raw = _as_bytes(ipv6_payload)
    if raw is None:
        return None
    try:
        eth_offset = _ethernet_ipv6_offset(raw)
        if eth_offset is not None:
            return _parse_ipv6_ndp_packet(raw[eth_offset:])
        if len(raw) >= 40 and raw[0] >> 4 == 6:
            return _parse_ipv6_ndp_packet(raw)
        return _parse_ndp_icmp(raw, None)
    except _PARSE_ERRORS:
        return None

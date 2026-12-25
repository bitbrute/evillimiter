"""Unit tests for application parsers and ICMPv6/NDP utilities."""

import hashlib
import ipaddress
import struct

import pytest

from evillimiter.networking.app_parsers import (
    DhcpMessage,
    DnsMessage,
    DnsQuestion,
    DnsRecord,
    NdpMessage,
    SsdpMessage,
    parse_dhcp,
    parse_dns,
    parse_ipv6_ndp,
    parse_ndp,
    parse_ssdp,
)
from evillimiter.networking.raw_socket_utils import (
    IPv6NeighborAdvertisement,
    icmpv6_checksum,
    ip_to_bytes,
    mac_to_bytes,
    parse_ipv6_neighbor_advertisement,
    serialize_icmpv6_echo_request,
    serialize_ipv6_router_solicitation,
    serialize_neighbor_advertisement,
    serialize_router_advertisement,
)


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _checksum_sums_zero(src: str, dst: str, icmp: bytes) -> bool:
    return icmpv6_checksum(src, dst, icmp) == 0


# ---------------------------------------------------------------------------
# DHCP
# ---------------------------------------------------------------------------


def _dhcp_packet(options: bytes, *, htype=1, hlen=6, chaddr=b"\xaa\xbb\xcc\xdd\xee\xff") -> bytes:
    bootp = struct.pack(
        ">BBBBIHH4s4s4s4s16s64s128s",
        1,  # BOOTREQUEST
        htype,
        hlen,
        0,  # hops
        0x12345678,  # xid
        0,
        0,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        chaddr.ljust(16, b"\x00")[:16],
        b"\x00" * 64,
        b"\x00" * 128,
    )
    assert len(bootp) == 236
    return bootp + b"\x63\x82\x53\x63" + options


def test_parse_dhcp_golden_options_and_chaddr():
    option_61 = b"\x01" + _mac_bytes("aa:bb:cc:dd:ee:ff")
    options = b"".join(
        [
            b"\x35\x01\x03",  # option 53: DHCPREQUEST
            b"\x0c\x05host1",  # option 12: hostname
            b"\x37\x04\x01\x03\x06\x0f",  # option 55: [1, 3, 6, 15]
            b"\x39\x02\x05\xdc",  # option 57: max message size 1500
            b"\x3c\x04MSFT",  # option 60: vendor class
            b"\x3d" + bytes([len(option_61)]) + option_61,  # option 61
            b"\xff",
        ]
    )
    msg = parse_dhcp(_dhcp_packet(options))
    assert msg == DhcpMessage(
        client_mac="aa:bb:cc:dd:ee:ff",
        message_type=3,
        hostname="host1",
        option_55=(1, 3, 6, 15),
        max_message_size=1500,
        vendor_class="MSFT",
        client_id_hash=hashlib.sha256(option_61).hexdigest(),
    )


def test_parse_dhcp_minimal_defaults():
    msg = parse_dhcp(_dhcp_packet(b"\x35\x01\x01\xff"))
    assert msg is not None
    assert msg.client_mac == "aa:bb:cc:dd:ee:ff"
    assert msg.message_type == 1
    assert msg.option_55 == ()
    assert msg.hostname is None
    assert msg.max_message_size is None
    assert msg.vendor_class is None
    assert msg.client_id_hash is None


def test_parse_dhcp_rejects_malformed_option_length():
    # Option length claims 200 bytes, only 1 available.
    payload = _dhcp_packet(b"\x0c\xc8A")
    assert parse_dhcp(payload) is None


def test_parse_dhcp_rejects_truncated_header_cookie_and_option_header():
    assert parse_dhcp(b"") is None
    assert parse_dhcp(b"\x00" * 239) is None
    assert parse_dhcp(b"\x00" * 236 + b"bad!") is None
    assert parse_dhcp(_dhcp_packet(b"\x0c")) is None
    assert parse_dhcp(_dhcp_packet(b"\x35\x00\xff")) is None


def test_parse_dhcp_rejects_invalid_hlen_and_non_bytes():
    assert parse_dhcp(_dhcp_packet(b"\x35\x01\x01\xff", hlen=17)) is None
    assert parse_dhcp(_dhcp_packet(b"\x35\x01\x01\xff", hlen=0)) is None
    assert parse_dhcp(None) is None  # type: ignore[arg-type]
    assert parse_dhcp("not bytes") is None  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# DNS / mDNS
# ---------------------------------------------------------------------------


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        if label:
            encoded = label.encode("ascii")
            out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _dns_header(txid, flags, qd, an, ns=0, ar=0) -> bytes:
    return struct.pack(">HHHHHH", txid, flags, qd, an, ns, ar)


def _question(name: str, qtype: int, qclass: int = 1) -> bytes:
    return _encode_name(name) + struct.pack(">HH", qtype, qclass)


def test_parse_dns_compressed_response_two_questions_three_answers():
    # Layout: header(12), q1, q2, answers with compressed names.
    # Answer names point to q1 name at offset 12.
    q1 = _question("example.com", 1, 1)
    q2 = _question("www.example.com", 1, 1)
    q2_offset = 12 + len(q1)
    header = _dns_header(0xABCD, 0x8180, 2, 3)
    # answer 1: name pointer -> q1, A 1.2.3.4
    a1 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([1, 2, 3, 4])
    # answer 2: name pointer -> q2 (www.example.com), CNAME to alias.example.com
    cname_rdata = _encode_name("alias.example.com")
    a2 = (
        struct.pack(">H", 0xC000 | q2_offset)
        + struct.pack(">HHIH", 5, 1, 60, len(cname_rdata))
        + cname_rdata
    )
    # answer 3: name pointer -> q1, AAAA 2001:db8::1
    a3 = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 120, 16) + ipaddress.IPv6Address(
        "2001:db8::1"
    ).packed
    payload = header + q1 + q2 + a1 + a2 + a3

    msg = parse_dns(payload)
    assert isinstance(msg, DnsMessage)
    assert msg.txid == 0xABCD
    assert msg.is_response is True
    assert msg.questions == (
        DnsQuestion("example.com", 1, 1),
        DnsQuestion("www.example.com", 1, 1),
    )
    assert msg.answers == (
        DnsRecord("example.com", 1, 300, "1.2.3.4"),
        DnsRecord("www.example.com", 5, 60, "alias.example.com"),
        DnsRecord("example.com", 28, 120, "2001:db8::1"),
    )


def test_parse_dns_pointer_loop_returns_none_without_hanging():
    header = _dns_header(1, 0x8180, 1, 0)
    # Question name at offset 12 is a pointer back to itself.
    loop = b"\xc0\x0c"
    assert parse_dns(header + loop + struct.pack(">HH", 1, 1)) is None

    # Two-pointer cycle as an answer name.
    header = _dns_header(2, 0x8180, 0, 1)
    # At offset 12: pointer to 14; at 14: pointer to 12.
    # Answer name is pointer to 12, then type/class/ttl/rdlen.
    loop_chain = b"\xc0\x0e\xc0\x0c"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 4) + b"\x01\x02\x03\x04"
    assert parse_dns(header + loop_chain + answer) is None


def test_parse_dns_pointer_depth_is_bounded():
    # Build 17 chained pointers ending in a valid name. The 17th pointer
    # exceeds the 16-pointer bound.
    header = _dns_header(3, 0x8180, 1, 0)
    base = len(header)
    chain = bytearray()
    # Each pointer occupies 2 bytes and points to the next.
    for i in range(17):
        target = base + 2 * (i + 1)
        chain += struct.pack(">H", 0xC000 | target)
    chain += _encode_name("a.b")
    payload = header + bytes(chain) + struct.pack(">HH", 1, 1)
    assert parse_dns(payload) is None

    # 16 pointers is within the bound.
    chain16 = bytearray()
    for i in range(16):
        target = base + 2 * (i + 1)
        chain16 += struct.pack(">H", 0xC000 | target)
    chain16 += _encode_name("a.b")
    payload16 = header + bytes(chain16) + struct.pack(">HH", 1, 1)
    msg = parse_dns(payload16)
    assert msg is not None
    assert msg.questions[0].name == "a.b"


def test_parse_dns_truncated_name_and_bad_label_returns_none():
    header = _dns_header(4, 0x0100, 1, 0)
    # Label claims 10 bytes but only 2 remain.
    assert parse_dns(header + b"\x0aab") is None
    # Truncated label header / missing terminator.
    assert parse_dns(header + b"\x03abc") is None
    # Reserved label bits (01) must be rejected.
    assert parse_dns(header + b"\x41abc\x00" + struct.pack(">HH", 1, 1)) is None
    # Pointer outside packet.
    assert parse_dns(header + b"\xff\xff" + struct.pack(">HH", 1, 1)) is None


def test_parse_dns_rejects_truncated_records_and_invalid_rdata():
    header = _dns_header(5, 0x8180, 0, 1)
    # Truncated RR fixed fields.
    assert parse_dns(header + b"\xc0\x0c\x00") is None
    # A record with wrong rdlength.
    bad_a = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 3) + b"\x01\x02\x03"
    assert parse_dns(header + bad_a) is None
    # rdlength past packet.
    overrun = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 10) + b"\x01"
    assert parse_dns(header + overrun) is None
    # Invalid AAAA length.
    bad_aaaa = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 1, 4) + b"\x00" * 4
    assert parse_dns(header + bad_aaaa) is None


def test_parse_dns_mdns_ptr_srv_txt_all_returned():
    # mDNS response with PTR, SRV, TXT in answer + A in additional.
    header = _dns_header(0xBEEF, 0x8400, 1, 3, 0, 1)
    q = _question("_http._tcp.local", 12, 1)
    q_off = 12
    # offsets calculated as we build
    base = len(header) + len(q)
    ptr_rdata = _encode_name("printer._http._tcp.local")
    ptr = struct.pack(">H", 0xC000 | q_off) + struct.pack(
        ">HHIH", 12, 1, 4500, len(ptr_rdata)
    ) + ptr_rdata
    # SRV name = pointer to PTR target offset inside ptr_rdata
    ptr_target_off = len(header) + len(q) + 12
    srv_rdata = struct.pack(">HHH", 0, 0, 631) + _encode_name("printer.local")
    srv = (
        struct.pack(">H", 0xC000 | ptr_target_off)
        + struct.pack(">HHIH", 33, 0x8001, 120, len(srv_rdata))
        + srv_rdata
    )
    txt_strings = [b"txtvers=1", b"path=/ipp"]
    txt_rdata = b"".join(bytes([len(s)]) + s for s in txt_strings)
    txt = (
        struct.pack(">H", 0xC000 | ptr_target_off)
        + struct.pack(">HHIH", 16, 1, 4500, len(txt_rdata))
        + txt_rdata
    )
    a_rdata = bytes([192, 168, 1, 50])
    a = (
        struct.pack(">H", 0xC000 | ptr_target_off)
        + struct.pack(">HHIH", 1, 1, 120, 4)
        + a_rdata
    )
    payload = header + q + ptr + srv + txt + a
    msg = parse_dns(payload)
    assert msg is not None
    assert msg.is_response is True
    assert msg.questions == (DnsQuestion("_http._tcp.local", 12, 1),)
    assert msg.answers[0] == DnsRecord(
        "_http._tcp.local", 12, 4500, "printer._http._tcp.local"
    )
    assert msg.answers[1].rtype == 33
    assert msg.answers[1].value == (0, 0, 631, "printer.local")
    assert msg.answers[2] == DnsRecord(
        "printer._http._tcp.local", 16, 4500, ("txtvers=1", "path=/ipp")
    )
    assert msg.answers[3] == DnsRecord(
        "printer._http._tcp.local", 1, 120, "192.168.1.50"
    )
    assert base > 0


def test_parse_dns_txt_truncated_and_non_bytes():
    header = _dns_header(6, 0x8180, 0, 1)
    bad_txt_rdata = b"\x05abc"
    txt = (
        b"\xc0\x0c"
        + struct.pack(">HHIH", 16, 1, 1, len(bad_txt_rdata))
        + bad_txt_rdata
    )
    # Name at offset 12 is a pointer into the RR itself, but even if the name
    # resolution fails or the TXT string is truncated this must be None.
    assert parse_dns(header + txt) is None
    assert parse_dns(None) is None  # type: ignore[arg-type]
    assert parse_dns(b"") is None


# ---------------------------------------------------------------------------
# SSDP
# ---------------------------------------------------------------------------


def test_parse_ssdp_request_headers_and_body_garbage():
    payload = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 2\r\n"
        b"ST: upnp:rootdevice\r\n"
        b"\r\n"
        b"\xff\x00garbage-not-http\r\n"
    )
    msg = parse_ssdp(payload)
    assert msg == SsdpMessage(
        is_response=False,
        location=None,
        server=None,
        usn=None,
        st="upnp:rootdevice",
        nt=None,
    )


def test_parse_ssdp_response_headers_case_insensitive_and_body_ignored():
    payload = (
        b"HTTP/1.1 200 OK\r\n"
        b"CACHE-CONTROL: max-age=1800\r\n"
        b"location: http://192.168.1.50:8080/desc.xml\r\n"
        b"Server: Linux UPnP/1.0\r\n"
        b"USN: uuid:device-1::urn:schemas-upnp-org:device:MediaServer:1\r\n"
        b"ST: urn:schemas-upnp-org:device:MediaServer:1\r\n"
        b"NT: upnp:rootdevice\r\n"
        b"\r\n"
        b"<html>ignored body \x00\xff</html>"
    )
    msg = parse_ssdp(payload)
    assert msg is not None
    assert msg.is_response is True
    assert msg.location == "http://192.168.1.50:8080/desc.xml"
    assert msg.server == "Linux UPnP/1.0"
    assert msg.usn == "uuid:device-1::urn:schemas-upnp-org:device:MediaServer:1"
    assert msg.st == "urn:schemas-upnp-org:device:MediaServer:1"
    assert msg.nt == "upnp:rootdevice"


def test_parse_ssdp_rejects_non_http_and_empty():
    assert parse_ssdp(b"") is None
    assert parse_ssdp(b"NOT HTTP AT ALL\r\nST: x\r\n\r\n") is None
    assert parse_ssdp(b"\xff\xfe\x00") is None
    assert parse_ssdp(None) is None  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# ICMPv6 / NDP
# ---------------------------------------------------------------------------

SRC_IPV6 = "fe80::1111"
DST_IPV6 = "ff02::1"
SRC_MAC = "02:00:00:00:00:11"
TARGET_IPV6 = "fe80::2222"
TARGET_MAC = "02:00:00:00:00:22"


def _ethernet_ipv6_payload(frame: bytes):
    ethertype = struct.unpack(">H", frame[12:14])[0]
    assert ethertype == 0x86DD
    assert frame[14] >> 4 == 6
    payload_len, next_header = struct.unpack(">HB", frame[18:21])
    assert next_header == 58
    src = str(ipaddress.IPv6Address(frame[22:38]))
    dst = str(ipaddress.IPv6Address(frame[38:54]))
    icmp = frame[54 : 54 + payload_len]
    assert len(icmp) == payload_len == len(frame) - 54
    return src, dst, icmp


def test_icmpv6_checksum_and_serializers_sum_to_zero():
    frames = [
        serialize_icmpv6_echo_request(
            SRC_MAC,
            SRC_IPV6,
            DST_IPV6,
            identifier=0x1234,
            sequence=7,
            payload=b"ping",
        ),
        serialize_ipv6_router_solicitation(SRC_MAC, SRC_IPV6, DST_IPV6),
        serialize_neighbor_advertisement(
            SRC_MAC, SRC_IPV6, TARGET_IPV6, TARGET_MAC, override=True
        ),
        serialize_router_advertisement(SRC_MAC, SRC_IPV6, 1800),
    ]
    for frame in frames:
        src, dst, icmp = _ethernet_ipv6_payload(frame)
        assert _checksum_sums_zero(src, dst, icmp)
        # Checksum over the zeroed payload equals the wire checksum field.
        zeroed = icmp[:2] + b"\x00\x00" + icmp[4:]
        expected = icmpv6_checksum(src, dst, zeroed)
        assert expected == struct.unpack(">H", icmp[2:4])[0]
        assert expected != 0


def test_serialize_echo_request_fields_and_unicast_requires_mac():
    frame = serialize_icmpv6_echo_request(
        SRC_MAC,
        SRC_IPV6,
        "fe80::3333",
        dst_mac="02:00:00:00:00:33",
        identifier=0xCAFE,
        sequence=2,
        payload=b"abc",
    )
    assert frame[0:6] == _mac_bytes("02:00:00:00:00:33")
    assert frame[6:12] == _mac_bytes(SRC_MAC)
    src, dst, icmp = _ethernet_ipv6_payload(frame)
    assert (src, dst) == (SRC_IPV6, "fe80::3333")
    assert icmp[0] == 128 and icmp[1] == 0
    assert struct.unpack(">HH", icmp[4:8]) == (0xCAFE, 2)
    assert icmp[8:] == b"abc"
    assert _checksum_sums_zero(src, dst, icmp)

    with pytest.raises(ValueError):
        serialize_icmpv6_echo_request(SRC_MAC, SRC_IPV6, "fe80::3333")


def test_router_solicitation_has_checksum_and_multicast_destination():
    frame = serialize_ipv6_router_solicitation(SRC_MAC, SRC_IPV6, DST_IPV6)
    assert frame[0:6] == bytes.fromhex("333300000001")
    assert frame[6:12] == _mac_bytes(SRC_MAC)
    src, dst, icmp = _ethernet_ipv6_payload(frame)
    assert (src, dst) == (SRC_IPV6, DST_IPV6)
    assert icmp[0] == 133 and icmp[1] == 0
    assert len(icmp) == 8
    assert _checksum_sums_zero(src, dst, icmp)


def test_neighbor_advertisement_roundtrip_and_option_offset():
    for override in (True, False):
        frame = serialize_neighbor_advertisement(
            SRC_MAC, SRC_IPV6, TARGET_IPV6, TARGET_MAC, override=override
        )
        src, dst, icmp = _ethernet_ipv6_payload(frame)
        assert (src, dst) == (SRC_IPV6, DST_IPV6)
        assert icmp[0] == 136 and icmp[1] == 0
        flags = struct.unpack(">I", icmp[4:8])[0]
        assert bool(flags & 0x20000000) is override
        # Correct wire offset: Ethernet 14 + IPv6 40 + NA fixed 24.
        assert frame[78] == 2  # Target Link-Layer Address option
        assert frame[79] == 1  # length 8 bytes
        assert frame[80:86] == _mac_bytes(TARGET_MAC)

        msg = parse_ipv6_ndp(frame)
        assert msg == NdpMessage(
            kind="na",
            src_mac=TARGET_MAC,
            src_ip=SRC_IPV6,
            target_ip=TARGET_IPV6,
            router_lifetime=0,
        )
        # Parsing the raw ICMPv6 payload uses the same offsets (no IPv6 header).
        assert parse_ndp(icmp) == NdpMessage(
            kind="na",
            src_mac=TARGET_MAC,
            src_ip=None,
            target_ip=TARGET_IPV6,
            router_lifetime=0,
        )
        # Parsing the full IPv6 packet also yields source IPv6.
        assert parse_ndp(frame[14:]) == NdpMessage(
            kind="na",
            src_mac=TARGET_MAC,
            src_ip=SRC_IPV6,
            target_ip=TARGET_IPV6,
            router_lifetime=0,
        )

        old = parse_ipv6_neighbor_advertisement(frame)
        assert old == IPv6NeighborAdvertisement(
            source_ipv6=SRC_IPV6, source_mac=TARGET_MAC
        )


def test_router_advertisement_roundtrip_lifetime_and_slla_offset():
    for lifetime in (1800, 0):
        frame = serialize_router_advertisement(SRC_MAC, SRC_IPV6, lifetime)
        src, dst, icmp = _ethernet_ipv6_payload(frame)
        assert (src, dst) == (SRC_IPV6, DST_IPV6)
        assert icmp[0] == 134 and icmp[1] == 0
        assert struct.unpack(">H", icmp[6:8])[0] == lifetime
        # RA fixed header is 16 bytes; option starts at 54 + 16 = 70.
        assert frame[70] == 1  # Source Link-Layer Address option
        assert frame[71] == 1
        assert frame[72:78] == _mac_bytes(SRC_MAC)

        msg = parse_ipv6_ndp(frame)
        assert msg == NdpMessage(
            kind="ra",
            src_mac=SRC_MAC,
            src_ip=SRC_IPV6,
            target_ip=None,
            router_lifetime=lifetime,
        )
        raw = parse_ndp(icmp)
        assert raw is not None
        assert raw.kind == "ra"
        assert raw.src_mac == SRC_MAC
        assert raw.router_lifetime == lifetime


def test_parse_ndp_neighbor_solicitation_and_malformed_inputs():
    # Build a valid Neighbor Solicitation with source link-layer option.
    src = ipaddress.IPv6Address(SRC_IPV6).packed
    dst = ipaddress.IPv6Address(DST_IPV6).packed
    target = ipaddress.IPv6Address(TARGET_IPV6).packed
    icmp = bytearray(
        struct.pack(">BBHI", 135, 0, 0, 0) + target + struct.pack(">BB", 1, 1) + _mac_bytes(SRC_MAC)
    )
    checksum = icmpv6_checksum(SRC_IPV6, DST_IPV6, bytes(icmp))
    icmp[2:4] = struct.pack(">H", checksum)
    ipv6 = struct.pack(">IHBB", 0x60000000, len(icmp), 58, 255) + src + dst
    ethernet = bytes.fromhex("333300000001") + _mac_bytes(SRC_MAC) + struct.pack(">H", 0x86DD)
    frame = ethernet + ipv6 + bytes(icmp)

    msg = parse_ndp(frame)
    assert msg == NdpMessage(
        kind="ns",
        src_mac=SRC_MAC,
        src_ip=SRC_IPV6,
        target_ip=TARGET_IPV6,
        router_lifetime=0,
    )
    assert parse_ipv6_neighbor_advertisement(frame) is None
    assert _checksum_sums_zero(SRC_IPV6, DST_IPV6, bytes(icmp))

    # Truncated / invalid option lengths must not leak exceptions or hang.
    bad_options = bytes(icmp)[:24] + b"\x01\x00" + b"\x00" * 6
    assert parse_ndp(bad_options) is None
    assert parse_ndp(bytes(icmp)[:23]) is None
    assert parse_ndp(b"\x88") is None
    assert parse_ndp(None) is None  # type: ignore[arg-type]
    assert parse_ipv6_ndp(b"") is None
    assert parse_ipv6_ndp(None) is None  # type: ignore[arg-type]
    assert parse_ipv6_ndp(frame[:20]) is None
    assert parse_ipv6_ndp(frame[:-4]) is None
    # Non-ICMPv6 next header must be rejected.
    bad_nh = frame[:20] + b"\x11" + frame[21:]
    assert parse_ipv6_ndp(bad_nh) is None
    # Unknown ICMPv6 type.
    unknown = bytearray(icmp)
    unknown[0] = 128
    assert parse_ndp(bytes(unknown)) is None


def test_parse_ndp_walks_multiple_options_and_rejects_truncated_option():
    # RA with a leading option of 8 bytes (type 3, unused) then SLLA option.
    src = ipaddress.IPv6Address(SRC_IPV6).packed
    dst = ipaddress.IPv6Address(DST_IPV6).packed
    ra_fixed = struct.pack(">BBHBBHII", 134, 0, 0, 64, 0, 900, 0, 0)
    options = b"\x03\x01" + b"\x00" * 6 + struct.pack(">BB", 1, 1) + _mac_bytes(SRC_MAC)
    icmp = bytearray(ra_fixed + options)
    icmp[2:4] = struct.pack(">H", icmpv6_checksum(SRC_IPV6, DST_IPV6, bytes(icmp)))
    ipv6 = struct.pack(">IHBB", 0x60000000, len(icmp), 58, 255) + src + dst
    frame = bytes.fromhex("333300000001") + _mac_bytes(SRC_MAC) + struct.pack(">H", 0x86DD) + ipv6 + bytes(icmp)
    msg = parse_ipv6_ndp(frame)
    assert msg is not None
    assert msg.kind == "ra"
    assert msg.src_mac == SRC_MAC
    assert msg.router_lifetime == 900
    # First option claims 3 units (24 bytes) but only 16 remain.
    truncated = bytearray(icmp)
    truncated[16] = 3
    truncated[17] = 3
    assert parse_ndp(bytes(truncated)) is None


def test_parsers_never_leak_exceptions_on_random_fuzz():
    import os

    for _ in range(200):
        data = os.urandom(128)
        assert parse_dhcp(data) is None or isinstance(parse_dhcp(data), DhcpMessage)
        assert parse_dns(data) is None or isinstance(parse_dns(data), DnsMessage)
        assert parse_ssdp(data) is None or isinstance(parse_ssdp(data), SsdpMessage)
        assert parse_ndp(data) is None or isinstance(parse_ndp(data), NdpMessage)
        assert parse_ipv6_ndp(data) is None or isinstance(parse_ipv6_ndp(data), NdpMessage)
        parse_ipv6_neighbor_advertisement(data)


def test_retained_byte_helpers():
    assert mac_to_bytes("00:11:22:33:44:55") == bytes.fromhex("001122334455")
    assert ip_to_bytes("192.168.1.10") == bytes([192, 168, 1, 10])

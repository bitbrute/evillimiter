"""Golden-byte and boundary tests for the bounded packet parser core."""

import ipaddress
import random

import pytest

from evillimiter.networking.packet_parser import (
    ArpMessage,
    EthernetFrame,
    IPv4Packet,
    IPv6Packet,
    UDPDatagram,
    ip_int,
    mac_int,
    parse_arp,
    parse_ethernet,
    parse_ipv4,
    parse_ipv6,
    parse_udp,
)


# Golden packets -----------------------------------------------------------

# Ethernet II (broadcast) / ARP request for 192.168.1.1 from 192.168.1.10.
ARP_FRAME_HEX = (
    "ffffffffffff0200000000010806"
    "0001080006040001"
    "020000000001c0a8010a"
    "000000000000c0a80101"
)

# 802.1Q VLAN 100, IPv4/UDP "hello", plus 10 bytes of Ethernet padding.
VLAN_IPV4_UDP_FRAME_HEX = (
    "020000000002020000000001810000640800"
    "450000211c46400040110000c0a8010ac0a80114"
    "30390035000d000068656c6c6f"
    "00000000000000000000"
)

# QinQ outer VLAN 200 (0x88a8), inner VLAN 300 (0x8100), bare IPv4 header.
QINQ_FRAME_HEX = (
    "02000000000202000000000188a800c8"
    "8100012c0800"
    "4500001400010000201100000a0000010a000002"
)

# IPv4 IHL=6 with options, UDP ports 1111/2222, payload "abc".
IPV4_OPTIONS_UDP_HEX = (
    "4600002300010000201100000a0000010a000002"
    "01010101"
    "045708ae000b0000616263"
)

# Ethernet + 802.1Q VLAN (high PCP bits set) carrying the options packet.
VLAN_PCP_FRAME_HEX = (
    "0200000000020200000000018100e0640800"
    + IPV4_OPTIONS_UDP_HEX
)

# IPv6 + UDP ports 5000/6000, payload "test".
IPV6_UDP_HEX = (
    "60000000000c1140"
    "20010db8000000000000000000000001"
    "20010db8000000000000000000000002"
    "13881770000c000074657374"
)

# IPv6 with Hop-by-Hop -> Destination Options -> UDP.
IPV6_EXTENSIONS_HEX = (
    "60000000001c0040"
    "20010db8000000000000000000000001"
    "20010db8000000000000000000000002"
    "3c00000000000000"
    "1100000000000000"
    "13881770000c000074657374"
)

# IPv6 with a Fragment header (first fragment, M=1), payload "test".
IPV6_FRAGMENT_HEX = (
    "60000000000c2c40"
    "20010db8000000000000000000000001"
    "20010db8000000000000000000000002"
    "1100000100000001"
    "74657374"
)

# IPv6 with a non-first Fragment header (offset 185, M=0), payload "test".
IPV6_LATER_FRAGMENT_HEX = (
    "60000000000c2c40"
    "20010db8000000000000000000000001"
    "20010db8000000000000000000000002"
    "110005c800000001"
    "74657374"
)


def _hex(text):
    return bytes.fromhex(text)


# Ethernet / VLAN ----------------------------------------------------------


def test_parse_ethernet_plain_arp_frame():
    frame = parse_ethernet(_hex(ARP_FRAME_HEX))

    assert isinstance(frame, EthernetFrame)
    assert frame.dst_mac == "ff:ff:ff:ff:ff:ff"
    assert frame.src_mac == "02:00:00:00:00:01"
    assert frame.ethertype == 0x0806
    assert frame.vlan_ids == ()
    assert frame.payload == _hex(ARP_FRAME_HEX)[14:]
    assert frame.wire_len == 42


def test_parse_ethernet_8021q_ipv4_udp_with_padding():
    raw = _hex(VLAN_IPV4_UDP_FRAME_HEX)
    frame = parse_ethernet(raw)

    assert frame is not None
    assert frame.src_mac == "02:00:00:00:00:01"
    assert frame.dst_mac == "02:00:00:00:00:02"
    assert frame.ethertype == 0x0800
    assert frame.vlan_ids == (100,)
    assert frame.wire_len == 61
    assert frame.payload == raw[18:]

    ipv4 = parse_ipv4(frame.payload)
    assert ipv4 is not None
    assert ipv4.total_length == 33
    assert ipv4.payload == _hex("30390035000d000068656c6c6f")

    udp = parse_udp(ipv4.payload)
    assert udp is not None
    assert udp == UDPDatagram(src_port=12345, dst_port=53, payload=b"hello")


def test_parse_ethernet_qinq_double_tag():
    frame = parse_ethernet(_hex(QINQ_FRAME_HEX))

    assert frame is not None
    assert frame.ethertype == 0x0800
    assert frame.vlan_ids == (200, 300)
    assert frame.wire_len == 42
    assert frame.src_mac == "02:00:00:00:00:01"
    assert frame.dst_mac == "02:00:00:00:00:02"

    ipv4 = parse_ipv4(frame.payload)
    assert ipv4 is not None
    assert ipv4.src_ip == "10.0.0.1"
    assert ipv4.dst_ip == "10.0.0.2"
    assert ipv4.total_length == 20
    assert ipv4.payload == b""


def test_parse_ethernet_vlan_extracts_only_low_12_bits():
    frame = parse_ethernet(_hex(VLAN_PCP_FRAME_HEX))

    assert frame is not None
    assert frame.vlan_ids == (100,)
    assert frame.ethertype == 0x0800
    ipv4 = parse_ipv4(frame.payload)
    assert ipv4 is not None
    assert ipv4.header_length == 24


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x00" * 13,
        _hex("ffffffffffff02000000000181000064"),
        _hex("ffffffffffff02000000000188a800c8810001"),
    ],
)
def test_parse_ethernet_rejects_truncated_input(raw):
    assert parse_ethernet(raw) is None


def test_parse_ethernet_accepts_memoryview_and_returns_bytes():
    frame = parse_ethernet(memoryview(_hex(ARP_FRAME_HEX)))

    assert frame is not None
    assert isinstance(frame.payload, bytes)
    assert frame.wire_len == 42


# ARP ----------------------------------------------------------------------


def test_parse_arp_golden_request():
    arp = parse_arp(_hex(ARP_FRAME_HEX)[14:])

    assert arp == ArpMessage(
        op=1,
        sender_mac="02:00:00:00:00:01",
        sender_ip="192.168.1.10",
        target_mac="00:00:00:00:00:00",
        target_ip="192.168.1.1",
    )


def test_parse_arp_accepts_reply_and_trailing_padding():
    payload = bytearray(_hex(ARP_FRAME_HEX)[14:])
    payload[6:8] = b"\x00\x02"
    payload[18:24] = b"\xaa\xbb\xcc\xdd\xee\xff"
    payload.extend(b"\x00" * 18)

    arp = parse_arp(bytes(payload))

    assert arp is not None
    assert arp.op == 2
    assert arp.target_mac == "aa:bb:cc:dd:ee:ff"


@pytest.mark.parametrize(
    ("offset", "replacement"),
    [
        (0, b"\x00\x02"),  # htype != 1
        (2, b"\x86\xdd"),  # ptype != 0x0800
        (4, b"\x05"),  # hlen != 6
        (5, b"\x06"),  # plen != 4
        (6, b"\x00\x03"),  # op not 1/2
        (6, b"\x00\x00"),  # op zero
    ],
)
def test_parse_arp_rejects_invalid_header_fields(offset, replacement):
    payload = bytearray(_hex(ARP_FRAME_HEX)[14:])
    payload[offset : offset + len(replacement)] = replacement

    assert parse_arp(bytes(payload)) is None


def test_parse_arp_rejects_truncated():
    payload = _hex(ARP_FRAME_HEX)[14:]

    assert parse_arp(payload[:27]) is None
    assert parse_arp(b"") is None


# IPv4 ---------------------------------------------------------------------


def test_parse_ipv4_with_options_and_udp_payload():
    packet = parse_ipv4(_hex(IPV4_OPTIONS_UDP_HEX))

    assert isinstance(packet, IPv4Packet)
    assert packet.src_ip == "10.0.0.1"
    assert packet.dst_ip == "10.0.0.2"
    assert packet.protocol == 17
    assert packet.ttl == 32
    assert packet.total_length == 35
    assert packet.header_length == 24
    assert packet.payload == _hex("045708ae000b0000616263")
    assert packet.src_ip_int == 0x0A000001
    assert packet.dst_ip_int == 0x0A000002
    assert packet.fragment_offset == 0

    udp = parse_udp(packet.payload)
    assert udp == UDPDatagram(src_port=1111, dst_port=2222, payload=b"abc")


def test_parse_ipv4_bounds_payload_by_total_length_ignoring_padding():
    golden = _hex(IPV4_OPTIONS_UDP_HEX)

    packet = parse_ipv4(golden + b"\x00" * 12)

    assert packet is not None
    assert packet.total_length == 35
    assert packet.payload == golden[24:35]


def test_parse_ipv4_exposes_fragment_offset():
    header = bytearray(_hex("45000014000120b940110000c0a8010ac0a80114"))
    packet = parse_ipv4(bytes(header))
    assert packet is not None
    assert packet.fragment_offset == 185

    header[6:8] = b"\x40\x00"
    packet = parse_ipv4(bytes(header))
    assert packet is not None
    assert packet.fragment_offset == 0


def _mutate_ipv4_golden(offset, replacement, *, source_hex=IPV4_OPTIONS_UDP_HEX):
    raw = bytearray(_hex(source_hex))
    raw[offset : offset + len(replacement)] = replacement
    return bytes(raw)


@pytest.mark.parametrize(
    "raw",
    [
        _hex(IPV4_OPTIONS_UDP_HEX)[:19],
        b"",
        _mutate_ipv4_golden(0, b"\x44"),  # IHL 4 (< 5)
        _mutate_ipv4_golden(0, b"\x65"),  # version 6, IHL 5
        _mutate_ipv4_golden(2, b"\x00\x00"),  # zero total length
        _mutate_ipv4_golden(2, b"\x00\x14"),  # total length < IHL 6 header
        _mutate_ipv4_golden(2, b"\x00\x24"),  # total length > available
        _hex(IPV4_OPTIONS_UDP_HEX)[:22],  # header truncated inside options
    ],
)
def test_parse_ipv4_rejects_malformed(raw):
    assert parse_ipv4(raw) is None


# UDP ----------------------------------------------------------------------


def test_parse_udp_trims_trailing_bytes_to_udp_length():
    udp = parse_udp(_hex("30390035000d000068656c6c6f") + b"\xde\xad")

    assert udp == UDPDatagram(src_port=12345, dst_port=53, payload=b"hello")


def test_parse_udp_zero_payload_is_allowed():
    udp = parse_udp(_hex("3039003500080000"))

    assert udp == UDPDatagram(src_port=12345, dst_port=53, payload=b"")


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        _hex("30390035000d0000"),  # header only but length says 13
        _hex("3039003500050000"),  # length < 8
        _hex("3039003500000000"),  # zero length
        _hex("3039003500070000") + b"x" * 10,  # length < header despite data
    ],
)
def test_parse_udp_rejects_malformed(raw):
    assert parse_udp(raw) is None


# IPv6 ---------------------------------------------------------------------


def test_parse_ipv6_udp_golden():
    packet = parse_ipv6(_hex(IPV6_UDP_HEX))

    assert isinstance(packet, IPv6Packet)
    assert packet.src_ip == "2001:db8::1"
    assert packet.dst_ip == "2001:db8::2"
    assert packet.next_header == 17
    assert packet.payload_length == 12
    assert packet.payload == _hex("13881770000c000074657374")
    assert packet.src_ip_int == int(ipaddress.IPv6Address("2001:db8::1"))
    assert packet.dst_ip_int == int(ipaddress.IPv6Address("2001:db8::2"))
    assert packet.is_fragment is False


def test_parse_ipv6_walks_extensions_to_udp():
    packet = parse_ipv6(_hex(IPV6_EXTENSIONS_HEX))

    assert packet is not None
    assert packet.next_header == 17
    assert packet.payload_length == 28
    assert packet.payload == _hex("13881770000c000074657374")
    assert packet.is_fragment is False


@pytest.mark.parametrize("hex_packet", [IPV6_FRAGMENT_HEX, IPV6_LATER_FRAGMENT_HEX])
def test_parse_ipv6_marks_fragment_and_stops_extension_walk(hex_packet):
    packet = parse_ipv6(_hex(hex_packet))

    assert packet is not None
    assert packet.is_fragment is True
    assert packet.next_header == 17
    assert packet.payload == b"test"
    assert packet.payload_length == 12


def _mutate_ipv6_golden(offset, replacement, *, source_hex=IPV6_UDP_HEX):
    raw = bytearray(_hex(source_hex))
    raw[offset : offset + len(replacement)] = replacement
    return bytes(raw)


def test_parse_ipv6_rejects_truncated_extensions_and_fragments():
    # Base says 8 bytes of Hop-by-Hop options, ext header claims 16 bytes.
    truncated_hop = _mutate_ipv6_golden(6, b"\x00")
    truncated_hop = truncated_hop[:4] + b"\x00\x08" + truncated_hop[6:]
    truncated_hop = truncated_hop[:40] + b"\x11\x01\x00\x00\x00\x00\x00\x00"
    assert parse_ipv6(truncated_hop) is None

    # Fragment header with only 4 of its 8 bytes present (payload length says 4).
    truncated_fragment = bytearray(_hex(IPV6_FRAGMENT_HEX))
    truncated_fragment[4:6] = b"\x00\x04"
    assert parse_ipv6(bytes(truncated_fragment)[:44]) is None


@pytest.mark.parametrize(
    "raw",
    [
        _hex(IPV6_UDP_HEX)[:39],
        _hex(IPV6_UDP_HEX)[:40],  # payload length 12, no payload present
        _mutate_ipv6_golden(0, b"\x50"),  # version 5
        _mutate_ipv6_golden(4, b"\x00\x0d"),  # payload length exceeds bytes
        _hex(IPV6_EXTENSIONS_HEX)[:47],  # truncated extension header
    ],
)
def test_parse_ipv6_rejects_malformed(raw):
    assert parse_ipv6(raw) is None


def test_parse_ipv6_extension_walk_is_bounded():
    # Eight 8-byte Hop-by-Hop headers are allowed; the ninth exceeds the bound.
    def chain(count):
        extensions = b""
        for index in range(count):
            next_header = 0 if index + 1 < count else 17
            extensions += bytes([next_header, 0]) + b"\x00" * 6
        payload = extensions + _hex("13881770000c000074657374")
        header = (
            b"\x60\x00\x00\x00"
            + len(payload).to_bytes(2, "big")
            + b"\x00\x40"
            + bytes.fromhex("20010db8000000000000000000000001")
            + bytes.fromhex("20010db8000000000000000000000002")
        )
        return header + payload

    assert parse_ipv6(chain(8)) is not None
    assert parse_ipv6(chain(9)) is None


# Index helpers ------------------------------------------------------------


def test_mac_int():
    assert mac_int("02:00:00:00:00:01") == 0x020000000001
    assert mac_int("AA:BB:CC:DD:EE:FF") == 0xAABBCCDDEEFF


@pytest.mark.parametrize(
    "mac",
    [
        "",
        "02:00:00:00:00",
        "02:00:00:00:00:01:02",
        "2:0:0:0:0:1",
        "02-00-00-00-00-01",
        "020000000001",
        "gg:00:00:00:00:01",
        " 02:00:00:00:00:01",
        "02:00:00:00:00:01 ",
        None,
    ],
)
def test_mac_int_rejects_invalid(mac):
    with pytest.raises(ValueError):
        mac_int(mac)


def test_ip_int_supports_ipv4_and_ipv6():
    assert ip_int("192.168.1.10") == 0xC0A8010A
    assert ip_int("2001:db8::1") == 0x20010DB8000000000000000000000001


@pytest.mark.parametrize(
    "ip",
    ["", "192.168.1.256", "192.168.001.1", " 192.168.1.1", "not-an-ip", "fe80::1%eth0", None],
)
def test_ip_int_rejects_invalid(ip):
    with pytest.raises(ValueError):
        ip_int(ip)


# Robustness ---------------------------------------------------------------


def test_parsers_never_raise_on_malformed_bytes():
    parsers = (
        (parse_ethernet, EthernetFrame),
        (parse_arp, ArpMessage),
        (parse_ipv4, IPv4Packet),
        (parse_ipv6, IPv6Packet),
        (parse_udp, UDPDatagram),
    )
    rng = random.Random(20261225)

    for _ in range(200):
        length = rng.randrange(0, 96)
        data = bytes(rng.randrange(256) for _ in range(length))
        for parser, result_type in parsers:
            result = parser(data)
            assert result is None or isinstance(result, result_type)

    for parser, _ in parsers:
        assert parser(None) is None
        assert parser("not bytes") is None

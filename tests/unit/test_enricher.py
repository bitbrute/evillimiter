"""Tests for the safe SSDP fetcher, NetBIOS decoding and the HostEnricher."""

from __future__ import annotations

import http.client
import struct
import threading
import time

import pytest

from evillimiter.networking import enrich
from evillimiter.networking.enrich import (
    HostEnricher,
    decode_netbios_nbstat,
    parse_upnp_model,
    safe_http_fetcher,
)
from evillimiter.networking.app_parsers import SsdpMessage
from evillimiter.networking.host import HostObservation, NameSource
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame
from evillimiter.networking.packet_parser import EthernetFrame, IPv4Packet, UDPDatagram
from evillimiter.networking.policy_model import HostAddress
from tests.fakes import FakePacketBus

MAC_A = "02:00:00:00:00:0a"
MAC_B = "02:00:00:00:00:0b"
IP_A = "192.168.1.10"
IP_B = "192.168.1.11"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def wait_for(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition not reached in time")


def ssdp_frame(src_ip: str, location: str) -> PacketFrame:
    ssdp = SsdpMessage(is_response=True, location=location)
    ipv4 = IPv4Packet(
        src_ip=src_ip,
        dst_ip="192.168.1.1",
        protocol=17,
        ttl=64,
        total_length=0,
        header_length=20,
        payload=b"",
        src_ip_int=0,
        dst_ip_int=0,
    )
    eth = EthernetFrame(
        src_mac=MAC_A,
        dst_mac="ff:ff:ff:ff:ff:ff",
        ethertype=0x0800,
        vlan_ids=(),
        payload=b"",
        wire_len=0,
    )
    return PacketFrame(
        timestamp=0.0,
        interface="eth0",
        direction=LinkDirection.TO_LOCAL,
        wire_len=0,
        ethernet=eth,
        ipv4=ipv4,
        udp=UDPDatagram(src_port=1900, dst_port=1900, payload=b""),
        ssdp=ssdp,
    )


def make_registry(clock: FakeClock) -> HostRegistry:
    registry = HostRegistry(clock=clock)
    registry.observe(
        HostObservation(MAC_A, addresses=(HostAddress(4, IP_A),), observed_at=clock.now)
    )
    registry.observe(
        HostObservation(MAC_B, addresses=(HostAddress(4, IP_B),), observed_at=clock.now)
    )
    return registry


# --- safe_http_fetcher ------------------------------------------------------


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self._pos = 0

    def read1(self, n: int = 65536) -> bytes:
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def read(self, amt: int | None = None) -> bytes:
        return self._body if amt is None else self._body[:amt]


class FakeSock:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value) -> None:
        self.timeouts.append(value)


class FakeConnection:
    instances: list["FakeConnection"] = []
    status = 200
    body = b"<root/>"
    sock = None

    def __init__(self, host, port=None, timeout=None, **_):
        self.host = host
        self.port = port
        self.timeout = timeout
        FakeConnection.instances.append(self)

    def connect(self):
        self.sock = FakeSock()

    def request(self, method, url, headers=None):
        self.url = url

    def getresponse(self):
        return FakeResponse(FakeConnection.status, FakeConnection.body)

    def close(self):
        pass


class FakeDripResponse:
    """Slow-drip body: each read blocks ~10 ms for one byte, forever."""

    status = 200

    def read1(self, n: int = 65536) -> bytes:
        time.sleep(0.01)
        return b"a"

    def read(self, amt: int | None = None) -> bytes:
        # Blocking-style read loops until amt bytes; capped so red tests end.
        for _ in range(min(amt or 500, 500)):
            time.sleep(0.01)
        return b"a" * 500


class FakeDripConnection(FakeConnection):
    def getresponse(self):
        return FakeDripResponse()


@pytest.fixture
def fake_conn(monkeypatch):
    FakeConnection.instances = []
    FakeConnection.status = 200
    FakeConnection.body = b"<root/>"
    monkeypatch.setattr(http.client, "HTTPConnection", FakeConnection)
    return FakeConnection


@pytest.mark.parametrize(
    "location, sender",
    [
        ("https://10.0.0.5/desc.xml", "10.0.0.5"),
        ("file:///etc/passwd", "10.0.0.5"),
        ("http://10.0.0.6/desc.xml", "10.0.0.5"),  # host != sender
        ("http://8.8.8.8/desc.xml", "8.8.8.8"),  # public
        ("http://0.0.0.0/desc.xml", "0.0.0.0"),  # unspecified
        ("http://224.0.0.1/desc.xml", "224.0.0.1"),  # multicast
        ("http://[fe80::1]/desc.xml", "fe80::1"),  # IPv6 literal, link-local
        ("http://[::1]/desc.xml", "::1"),  # IPv6 literal, loopback
        ("http://10.0.0.5\r\nX: y/desc.xml", "10.0.0.5"),  # header injection
    ],
)
def test_safe_fetcher_rejects_disallowed_targets(fake_conn, location, sender):
    assert safe_http_fetcher(location, sender) is None
    assert fake_conn.instances == []


@pytest.mark.parametrize("sender", ["127.0.0.1", "169.254.1.1"])
def test_safe_fetcher_allows_loopback_and_link_local(fake_conn, sender):
    fake_conn.body = b"<root/>"
    assert safe_http_fetcher(f"http://{sender}/d.xml", sender) == "<root/>"


def test_safe_fetcher_rejects_redirect(fake_conn):
    fake_conn.status = 302
    assert safe_http_fetcher("http://10.0.0.5/desc.xml", "10.0.0.5") is None


def test_safe_fetcher_total_deadline_on_slow_drip(monkeypatch):
    monkeypatch.setattr(http.client, "HTTPConnection", FakeDripConnection)
    started = time.monotonic()
    body = safe_http_fetcher("http://10.0.0.5/desc.xml", "10.0.0.5", timeout=0.2)
    elapsed = time.monotonic() - started
    assert body is None
    assert elapsed < 1.0


class SlowConnectConnection(FakeConnection):
    def connect(self):
        time.sleep(0.6)  # ignores timeout; must still count against the total
        self.sock = FakeSock()


class SlowHeaderConnection(FakeConnection):
    def getresponse(self):
        time.sleep(0.7)  # header phase blocks past the deadline
        return FakeResponse(200, b"<root/>")


class EofAfterDeadlineResponse:
    status = 200

    def __init__(self) -> None:
        self._sent = False

    def read1(self, n: int = 65536) -> bytes:
        if not self._sent:
            self._sent = True
            return b"<friendlyName>Half"
        time.sleep(0.6)  # abort-like: deadline passes, then EOF
        return b""


class EofAfterDeadlineConnection(FakeConnection):
    def getresponse(self):
        return EofAfterDeadlineResponse()


@pytest.mark.parametrize(
    "conn_cls",
    [SlowConnectConnection, SlowHeaderConnection, EofAfterDeadlineConnection],
)
def test_safe_fetcher_total_deadline_covers_connect_header_body(monkeypatch, conn_cls):
    monkeypatch.setattr(http.client, "HTTPConnection", conn_cls)
    started = time.monotonic()
    body = safe_http_fetcher("http://10.0.0.5/desc.xml", "10.0.0.5", timeout=0.5)
    elapsed = time.monotonic() - started
    assert body is None  # never a partial body as success after the deadline
    assert elapsed < 1.5


def test_safe_fetcher_connect_and_request_get_remaining_budget(fake_conn):
    fake_conn.body = b"<root/>"
    assert safe_http_fetcher("http://10.0.0.5/d.xml", "10.0.0.5", timeout=0.5)
    sock_timeouts = fake_conn.instances[0].sock.timeouts
    assert sock_timeouts and all(0 < t <= 0.5 for t in sock_timeouts)


def test_safe_fetcher_truncates_body(fake_conn):
    fake_conn.body = b"a" * 200_000
    body = safe_http_fetcher("http://10.0.0.5/desc.xml", "10.0.0.5")
    assert body is not None
    assert len(body) == 65536


def test_safe_fetcher_returns_body_for_private_host(fake_conn):
    fake_conn.body = b"<friendlyName>TV</friendlyName>"
    body = safe_http_fetcher("http://10.0.0.5:1900/desc.xml", "10.0.0.5", timeout=0.5)
    assert body == "<friendlyName>TV</friendlyName>"
    assert 0.4 < fake_conn.instances[0].timeout <= 0.5


# --- parse_upnp_model -------------------------------------------------------


def test_parse_upnp_model_prefers_friendly_name_and_strips_controls():
    body = "<root><modelName>M</modelName><friendlyName>Liv\x00ing\n Room <b>TV</b></friendlyName></root>"
    assert parse_upnp_model(body) == "Living Room TV"
    assert parse_upnp_model("<friendlyName> \x07 </friendlyName>") is None


def test_parse_upnp_model_falls_back_to_model_and_caps_length():
    body = "<root><modelName>" + "X" * 500 + "</modelName></root>"
    assert parse_upnp_model(body) == "X" * 128


def test_model_only_body_leaves_name_unset():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    enricher = make_enricher(
        bus,
        registry,
        clock,
        fetcher=lambda loc, ip: "<root><modelName>RouterX</modelName></root>",
    )
    enricher.start()
    enricher.set_active(True)
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/desc.xml"))
    wait_for(lambda: registry.get_by_mac(MAC_A).fingerprint is not None)
    enricher.stop()
    host = registry.get_by_mac(MAC_A)
    assert host.name is None
    assert host.fingerprint.upnp_model == "RouterX"


def test_parse_upnp_model_none_when_missing():
    assert parse_upnp_model("<root/>") is None


# --- NetBIOS decode ---------------------------------------------------------


def _encode_name(raw: bytes) -> bytes:
    out = bytearray(b"\x20")
    for byte in raw:
        out.append(ord("A") + (byte >> 4))
        out.append(ord("A") + (byte & 0x0F))
    out.append(0)
    return bytes(out)


def nbstat_response(name: str, txid: int = 0x1234) -> bytes:
    raw_name = name.encode("ascii").ljust(15, b" ") + b"\x00"
    entry = raw_name + struct.pack(">H", 0x0400)
    rdata = bytes([1]) + entry + b"\x00" * 6
    header = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 0)
    answer = (
        _encode_name(b"*" + b"\x00" * 15)
        + struct.pack(">HHIH", 0x21, 1, 0, len(rdata))
        + rdata
    )
    return header + answer


def test_decode_netbios_golden():
    assert decode_netbios_nbstat(nbstat_response("WORKSTATION1")) == "WORKSTATION1"


def test_decode_netbios_malformed_label_returns_none():
    payload = bytearray(nbstat_response("HOST"))
    payload[12] = 0x21  # label length no longer 0x20 -> malformed
    assert decode_netbios_nbstat(bytes(payload)) is None


def test_decode_netbios_truncated_returns_none():
    assert decode_netbios_nbstat(nbstat_response("HOST")[:20]) is None


# --- HostEnricher -----------------------------------------------------------


def make_enricher(bus, registry, clock, fetcher=None, resolver=None):
    return HostEnricher(
        bus,
        registry,
        fetcher=fetcher,
        netbios_resolver=resolver,
        clock=clock,
    )


def test_ssdp_fetch_sets_name_and_upnp_model():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    calls = []

    def fetcher(location, sender_ip):
        calls.append((location, sender_ip))
        return "<friendlyName>Kitchen Speaker</friendlyName>"

    enricher = make_enricher(bus, registry, clock, fetcher=fetcher)
    enricher.start()
    enricher.set_active(True)
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/desc.xml"))
    wait_for(lambda: registry.get_by_mac(MAC_A).name == "Kitchen Speaker")
    enricher.stop()

    host = registry.get_by_mac(MAC_A)
    assert host.name_source is NameSource.SSDP
    assert host.fingerprint.upnp_model == "Kitchen Speaker"
    assert calls == [("http://192.168.1.10/desc.xml", IP_A)]


def test_ssdp_saturation_drops_and_bounds_concurrency():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    lock = threading.Lock()
    release = threading.Event()
    state = {"current": 0, "max": 0, "done": 0}

    def fetcher(location, sender_ip):
        with lock:
            state["current"] += 1
            state["max"] = max(state["max"], state["current"])
        release.wait(2.0)
        with lock:
            state["current"] -= 1
            state["done"] += 1
        return None

    enricher = make_enricher(bus, registry, clock, fetcher=fetcher)
    enricher.start()
    enricher.set_active(True)
    for idx in range(5):
        bus.emit(ssdp_frame(IP_A, f"http://192.168.1.10/desc{idx}.xml"))
    release.set()
    wait_for(lambda: state["done"] == 2)
    enricher.stop()
    assert state["max"] <= 2
    assert enricher.dropped_count == 3


def test_dropped_location_is_not_cached_and_can_retry():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    release = threading.Event()
    seen = []

    def fetcher(location, sender_ip):
        seen.append(location)
        release.wait(2.0)
        return None

    enricher = make_enricher(bus, registry, clock, fetcher=fetcher)
    enricher.start()
    enricher.set_active(True)
    first = "http://192.168.1.10/a.xml"
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/b.xml"))
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/c.xml"))
    bus.emit(ssdp_frame(IP_A, first))  # saturated -> dropped
    release.set()
    wait_for(lambda: len(seen) == 2)
    wait_for(lambda: enricher._inflight == 0)
    bus.emit(ssdp_frame(IP_A, first))  # slots free again -> fetched
    wait_for(lambda: first in seen)
    enricher.stop()
    assert enricher.dropped_count == 1


def test_stale_cache_entries_are_pruned():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    enricher = make_enricher(bus, registry, clock, fetcher=lambda loc, ip: None)
    enricher.start()
    enricher.set_active(True)
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/old.xml"))
    wait_for(lambda: enricher._inflight == 0)
    clock.now += 601.0
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/new.xml"))
    time.sleep(0.05)
    enricher.stop()
    assert list(enricher._cache) == ["http://192.168.1.10/new.xml"]


def test_cache_not_written_when_submit_fails():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    enricher = make_enricher(bus, registry, clock, fetcher=lambda loc, ip: None)
    enricher.start()
    enricher.set_active(True)
    enricher._pool.shutdown(wait=False)
    location = "http://192.168.1.10/desc.xml"
    bus.emit(ssdp_frame(IP_A, location))
    assert location not in enricher._cache
    assert enricher._inflight == 0


def test_ssdp_cache_prevents_refetch_until_ttl():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    count = {"n": 0}

    def fetcher(location, sender_ip):
        count["n"] += 1
        return None

    enricher = make_enricher(bus, registry, clock, fetcher=fetcher)
    enricher.start()
    enricher.set_active(True)
    location = "http://192.168.1.10/desc.xml"
    bus.emit(ssdp_frame(IP_A, location))
    wait_for(lambda: count["n"] == 1)
    bus.emit(ssdp_frame(IP_A, location))
    time.sleep(0.05)
    assert count["n"] == 1

    clock.now += 601.0
    bus.emit(ssdp_frame(IP_A, location))
    wait_for(lambda: count["n"] == 2)
    enricher.stop()


def test_inactive_enricher_does_no_fetch_or_netbios():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()
    fetches = []
    queries = []

    enricher = make_enricher(
        bus,
        registry,
        clock,
        fetcher=lambda loc, ip: fetches.append(loc) or None,
        resolver=lambda ip, timeout: queries.append(ip) or None,
    )
    enricher.start()
    enricher.set_active(False)
    bus.emit(ssdp_frame(IP_A, "http://192.168.1.10/desc.xml"))
    enricher.probe_netbios(registry.snapshot())
    time.sleep(0.05)
    enricher.stop()
    assert fetches == []
    assert queries == []


def test_probe_netbios_applies_name_and_skips_manual():
    clock = FakeClock()
    registry = make_registry(clock)
    registry.observe(
        HostObservation(
            MAC_B,
            addresses=(HostAddress(4, IP_B),),
            name="manual-name",
            name_source=NameSource.MANUAL,
        )
    )
    bus = FakePacketBus()
    queries = []

    def resolver(ip, timeout):
        queries.append(ip)
        return "LAPTOP"

    enricher = make_enricher(bus, registry, clock, resolver=resolver)
    enricher.set_active(True)
    enricher.probe_netbios(registry.snapshot(), timeout=0.5)
    enricher.stop()

    assert queries == [IP_A]
    host = registry.get_by_mac(MAC_A)
    assert host.name == "LAPTOP"
    assert host.name_source is NameSource.NETBIOS
    assert host.fingerprint.netbios_name == "LAPTOP"
    assert registry.get_by_mac(MAC_B).name == "manual-name"


def test_probe_netbios_resolver_error_does_not_raise():
    clock = FakeClock()
    registry = make_registry(clock)
    bus = FakePacketBus()

    def resolver(ip, timeout):
        raise OSError("boom")

    enricher = make_enricher(bus, registry, clock, resolver=resolver)
    enricher.set_active(True)
    enricher.probe_netbios(registry.snapshot(), timeout=0.2)
    enricher.stop()
    assert registry.get_by_mac(MAC_A).name is None


def test_probe_netbios_bounded_workers_and_timeout():
    clock = FakeClock()
    registry = HostRegistry(clock=clock)
    for idx in range(6):
        registry.observe(
            HostObservation(
                f"02:00:00:00:01:{idx:02x}",
                addresses=(HostAddress(4, f"192.168.1.{20 + idx}"),),
            )
        )
    bus = FakePacketBus()
    lock = threading.Lock()
    release = threading.Event()
    state = {"current": 0, "max": 0}

    def hanging_resolver(ip, timeout):
        with lock:
            state["current"] += 1
            state["max"] = max(state["max"], state["current"])
        release.wait(5.0)  # ignores its own timeout to prove the bound holds
        with lock:
            state["current"] -= 1
        return None

    enricher = make_enricher(bus, registry, clock, resolver=hanging_resolver)
    enricher.set_active(True)
    started = time.monotonic()
    enricher.probe_netbios(registry.snapshot(), timeout=0.05)
    elapsed = time.monotonic() - started
    release.set()
    enricher.stop()
    assert state["max"] <= 4
    assert elapsed < 2.0

"""Passive host enrichment: bounded SSDP description fetch and NetBIOS names.

Nothing here shells out. The SSDP fetch is a direct ``http.client`` request to
an IP literal that must equal the SSDP sender, so a spoofed LOCATION cannot
steer the fetch to a third-party or public host.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import logging
import os
import re
import socket
import struct
import threading
import time
from typing import Any, Callable, Optional, Sequence
from urllib.parse import urlsplit

from .host import Host, HostFingerprint, HostObservation, NameSource
from .packet_bus import PacketFrame, PacketKind
from .policy_model import HostAddress

logger = logging.getLogger(__name__)

Fetcher = Callable[[str, str], Optional[str]]

_MAX_NAME = 128
_LOG_INTERVAL = 60.0


def _is_allowed_target(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip.version != 4:
        return False  # IPv6 literals are rejected outright (stricter than spec)
    if ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def safe_http_fetcher(
    location: str,
    sender_ip: str,
    *,
    timeout: float = 1.0,
    max_bytes: int = 65536,
) -> Optional[str]:
    """Fetch an SSDP description document from the sender itself.

    Only plain ``http`` to an IP literal equal to ``sender_ip`` is allowed, and
    that address must be private, loopback or link-local. Redirects are never
    followed, and the body is truncated at ``max_bytes``.
    """
    try:
        if not isinstance(location, str) or not isinstance(sender_ip, str):
            return None
        if any(ord(c) < 33 or ord(c) == 127 for c in location):
            return None
        parts = urlsplit(location)
        if parts.scheme != "http" or parts.username or parts.password:
            return None
        if not parts.hostname:
            return None
        target = ipaddress.ip_address(parts.hostname)
        sender = ipaddress.ip_address(sender_ip)
        if target != sender or not _is_allowed_target(target):
            return None
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
    except (ValueError, TypeError):
        return None

    deadline = time.monotonic() + timeout
    conn = http.client.HTTPConnection(str(target), port, timeout=timeout)
    try:
        # Every phase (connect, request, header, each body read) gets the
        # remaining budget of one TOTAL deadline, applied to the socket.
        conn.timeout = _remaining(deadline)
        conn.connect()
        _budget(conn.sock, deadline)
        conn.request(
            "GET",
            path,
            headers={"Host": f"{target}:{port}", "Connection": "close"},
        )
        _budget(conn.sock, deadline)
        response = conn.getresponse()
        if response.status != 200:
            return None
        body = bytearray()
        while len(body) < max_bytes:
            _budget(conn.sock, deadline)
            chunk = response.read1(min(8192, max_bytes - len(body)))
            # EOF or a read that ran past the deadline must not look like a
            # complete document: a partial body is never returned as success.
            if time.monotonic() >= deadline:
                return None
            if not chunk:
                break
            body += chunk
    except (OSError, http.client.HTTPException, _DeadlineExceeded):
        return None
    finally:
        conn.close()
    return bytes(body).decode("utf-8", errors="replace")


class _DeadlineExceeded(Exception):
    pass


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise _DeadlineExceeded()
    return left


def _budget(sock: Any, deadline: float) -> None:
    if sock is None:
        raise _DeadlineExceeded()
    sock.settimeout(_remaining(deadline))


def _sanitize(raw: str) -> Optional[str]:
    text = re.sub(r"<[^>]*>", "", raw)
    text = re.sub(r"[\t\r\n]", " ", text)
    text = re.sub(r"[\x00-\x1f\x7f]", "", text)
    text = " ".join(text.split())[:_MAX_NAME].strip()
    return text or None


def _upnp_tag(body: str, tag: str) -> Optional[str]:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", body, re.S | re.I)
    return _sanitize(match.group(1)) if match else None


def parse_upnp_friendly_name(body: str) -> Optional[str]:
    """Return only the sanitized ``<friendlyName>`` (the host name source)."""
    if not isinstance(body, str):
        return None
    return _upnp_tag(body, "friendlyName")


def parse_upnp_model(body: str) -> Optional[str]:
    """Return sanitized friendlyName, falling back to modelName (model only)."""
    if not isinstance(body, str):
        return None
    return _upnp_tag(body, "friendlyName") or _upnp_tag(body, "modelName")


def _encode_netbios_name(raw: bytes) -> bytes:
    out = bytearray(b"\x20")
    for byte in raw:
        out.append(ord("A") + (byte >> 4))
        out.append(ord("A") + (byte & 0x0F))
    out.append(0)
    return bytes(out)


def decode_netbios_nbstat(payload: bytes) -> Optional[str]:
    """Return the unique workstation name from an NBSTAT response, or None."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < 12 + 46:
        return None
    payload = bytes(payload)
    if payload[12] != 0x20 or payload[45] != 0x00:
        return None
    offset = 46
    if len(payload) < offset + 10:
        return None
    rdlength = struct.unpack(">H", payload[offset + 8 : offset + 10])[0]
    rdata = payload[offset + 10 : offset + 10 + rdlength]
    if len(rdata) < 1:
        return None
    count = rdata[0]
    for index in range(count):
        start = 1 + index * 18
        entry = rdata[start : start + 18]
        if len(entry) != 18:
            return None
        suffix = entry[15]
        flags = struct.unpack(">H", entry[16:18])[0]
        if suffix == 0x00 and not flags & 0x8000:
            name = entry[:15].rstrip(b" \x00").decode("ascii", errors="replace")
            if name and all(32 < ord(c) < 127 for c in name):
                return name
            return None
    return None


def _nbstat_query(ip: str, timeout: float = 1.0) -> Optional[str]:
    txid = os.urandom(2)
    query = (
        txid
        + struct.pack(">HHHHH", 0, 1, 0, 0, 0)
        + _encode_netbios_name(b"*" + b"\x00" * 15)
        + struct.pack(">HH", 0x21, 1)
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (ip, 137))
            data, addr = sock.recvfrom(1024)
    except OSError:
        return None
    if addr[0] != ip or data[:2] != txid:
        return None
    return decode_netbios_nbstat(data)


class HostEnricher:
    """Attach SSDP and NetBIOS names to known hosts without blocking the bus."""

    def __init__(
        self,
        bus: Any,
        registry: Any,
        *,
        fetcher: Optional[Fetcher] = None,
        netbios_resolver: Optional[Callable[[str, float], Optional[str]]] = None,
        max_fetch_workers: int = 2,
        max_netbios_workers: int = 4,
        cache_ttl: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._bus = bus
        self._registry = registry
        self._fetcher: Fetcher = fetcher or safe_http_fetcher
        self._netbios: Callable[[str, float], Optional[str]] = (
            netbios_resolver or _nbstat_query
        )
        self._max_fetch_workers = max(1, int(max_fetch_workers))
        self._max_netbios_workers = max(1, int(max_netbios_workers))
        self._cache_ttl = float(cache_ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._active = False
        self._cache: dict[str, float] = {}  # location -> expiry (monotonic clock)
        self._inflight = 0
        self.dropped_count = 0
        self._last_error_log = float("-inf")
        self._subscription: Any = None
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_fetch_workers,
            thread_name_prefix="enrich-ssdp",
        )

    # Lifecycle ----------------------------------------------------------------

    def start(self) -> None:
        if self._subscription is None:
            self._subscription = self._bus.subscribe(PacketKind.SSDP, self._on_frame)

    def stop(self) -> None:
        subscription, self._subscription = self._subscription, None
        if subscription is not None:
            subscription.cancel()
        self._active = False
        self._pool.shutdown(wait=False, cancel_futures=True)

    def set_active(self, allowed: bool) -> None:
        self._active = bool(allowed)

    # SSDP ---------------------------------------------------------------------

    def _on_frame(self, frame: PacketFrame) -> None:
        if not self._active or frame.ssdp is None or frame.ipv4 is None:
            return
        location = frame.ssdp.location
        if not location:
            return
        sender_ip = frame.ipv4.src_ip
        host = self._registry.get_by_address(HostAddress(4, sender_ip))
        if host is None:
            return
        now = self._clock()
        with self._lock:
            if self._cache.get(location, float("-inf")) > now:
                return
            if self._inflight >= self._max_fetch_workers:
                self.dropped_count += 1  # bounded: drop when saturated
                return
            self._inflight += 1
        try:
            self._pool.submit(self._fetch, host.mac, location, sender_ip)
        except RuntimeError:  # pool shut down
            with self._lock:
                self._inflight -= 1
            return
        with self._lock:  # cache only after a successful submit
            self._cache = {k: v for k, v in self._cache.items() if v > now}
            self._cache[location] = now + self._cache_ttl

    def _fetch(self, mac: str, location: str, sender_ip: str) -> None:
        try:
            if not self._active:
                return
            try:
                body = self._fetcher(location, sender_ip)
            except Exception as exc:  # never crash the worker
                self._log_error("SSDP fetch from %s failed: %s", sender_ip, exc)
                return
            if not body or not self._active:
                return
            model = parse_upnp_model(body)
            if model is None:
                return
            friendly = parse_upnp_friendly_name(body)  # name: friendlyName only
            self._registry.observe(
                HostObservation(
                    mac,
                    addresses=(HostAddress(4, sender_ip),),
                    name=friendly,
                    name_source=NameSource.SSDP if friendly else None,
                    fingerprint=HostFingerprint(upnp_model=model),
                )
            )
        finally:
            with self._lock:
                self._inflight -= 1

    def _log_error(self, message: str, *args: object) -> None:
        now = self._clock()
        with self._lock:
            if now - self._last_error_log < _LOG_INTERVAL:
                return
            self._last_error_log = now
        logger.warning(message, *args)

    # NetBIOS ------------------------------------------------------------------

    def probe_netbios(self, hosts: Sequence[Host], timeout: float = 1.0,
                      cancel: Optional[threading.Event] = None) -> None:
        if not self._active:
            return
        targets = [
            (host.mac, host.ipv4_addresses[0].address)
            for host in hosts
            if host.ipv4_addresses
            and host.name_source
            not in (NameSource.MANUAL, NameSource.DHCP, NameSource.MDNS)
        ]
        if not targets:
            return
        workers = min(self._max_netbios_workers, len(targets))
        rounds = -(-len(targets) // workers)
        # Not a `with` block: shutdown(wait=True) would block past the bound
        # if a resolver hangs. Stragglers are abandoned after the deadline.
        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="enrich-nbns"
        )
        try:
            futures = {
                pool.submit(self._netbios, ip, timeout): (mac, ip)
                for mac, ip in targets
            }
            done, _ = concurrent.futures.wait(
                futures, timeout=rounds * (timeout + 0.5)
            )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        for future in done:
            if cancel is not None and cancel.is_set():
                break
            mac, ip = futures[future]
            try:
                name = future.result()
            except Exception:
                continue
            if not name:
                continue
            self._registry.observe(
                HostObservation(
                    mac,
                    addresses=(HostAddress(4, ip),),
                    name=name,
                    name_source=NameSource.NETBIOS,
                    fingerprint=HostFingerprint(netbios_name=name),
                )
            )

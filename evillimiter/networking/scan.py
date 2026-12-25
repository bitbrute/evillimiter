"""Host scanner core: bounded ARP sweeps, passive windows and JSON rendering.

Rules enforced here:
- passive listeners subscribe before any active probe is sent;
- candidate ranges are validated and capped (``max_hosts``) before iteration;
- nothing is sent in PASSIVE mode; STEALTH sends ARP requests in random order
  with jitter and never runs enrichment;
- scans merge into the registry and never mark hosts gone or touch policy;
- no shell, no subprocess outside the injected runner, no packet capture
  helpers, and no sleeps inside bus callbacks (pacing runs on the caller thread).
"""

from __future__ import annotations

import ipaddress
import random
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

from evillimiter.networking.errors import ScanError
from evillimiter.networking.host import Host, HostObservation, normalize_mac
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import PacketFrame, PacketKind
from evillimiter.networking.packet_parser import ip_int
from evillimiter.networking.policy_model import Direction, HostAddress
from evillimiter.networking.raw_socket_utils import serialize_arp_packet

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
MAX_CANDIDATES = 4096
BALANCED_PACING = 0.005
STEALTH_JITTER = (0.015, 0.060)
RETRY_INTERVAL = 0.5
MAX_RETRIES = 2
POLL_STEP = 0.05
PROGRESS_INTERVAL = 0.1
SCHEMA_VERSION = 1


class ScanProfile(Enum):
    BALANCED = "balanced"
    STEALTH = "stealth"
    PASSIVE = "passive"


@dataclass(frozen=True)
class ScanOptions:
    iprange: Any = None
    profile: ScanProfile = ScanProfile.BALANCED
    fingerprint: bool = True
    include_ipv6: bool = False
    passive_duration: float = 5.0
    max_hosts: int = MAX_CANDIDATES
    show_progress: bool = False
    background: bool = False


@dataclass
class ScanStats:
    candidates: int = 0
    probed: int = 0
    retries: int = 0
    answered: int = 0
    passive_discovered: int = 0
    duration_seconds: float = 0.0
    cancelled: bool = False
    truncated: bool = False


@dataclass(frozen=True)
class ScanResult:
    hosts: tuple[Host, ...]
    stats: ScanStats


@dataclass
class _ScanState:
    pending: set[str] = field(default_factory=set)
    answered_macs: set[str] = field(default_factory=set)
    seen_macs: set[str] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)


def _parse_range(value: Any, max_hosts: int) -> tuple[ipaddress.IPv4Network, int]:
    """Validate the range and its size before any address is iterated."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except (TypeError, ValueError) as exc:
        raise ScanError(f"invalid scan range: {value!r}") from exc
    if network.version != 4:
        raise ScanError("active IPv6 scan is not supported yet")
    limit = min(int(max_hosts), MAX_CANDIDATES)
    count = network.num_addresses
    if network.prefixlen <= 30:
        count -= 2
    if count > limit:
        raise ScanError(f"scan range has {count} candidates, limit is {limit}")
    return network, count


def _sort_key(host: Host) -> tuple[int, int, str]:
    addresses = host.addresses
    if not addresses:
        return (9, 0, host.mac)
    first = min(addresses, key=lambda a: (a.family, ip_int(a.address)))
    return (first.family, ip_int(first.address), host.mac)


class HostScanner:
    def __init__(
        self,
        interface: str,
        gateway_ip: Optional[str],
        attacker_ip: Optional[str],
        local_mac: str,
        bus,
        runner,
        registry: HostRegistry,
        *,
        enricher=None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rng: Optional[random.Random] = None,
    ) -> None:
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.attacker_ip = attacker_ip
        self.local_mac = normalize_mac(local_mac)
        self._bus = bus
        self._runner = runner
        self._registry = registry
        self._enricher = enricher
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._lock = threading.Lock()
        self._scanning = False
        self._background_sub = None
        self._background_state = _ScanState()
        self.stats = ScanStats()

    # ----------------------------------------------------------------- scan
    def scan(
        self,
        options: ScanOptions,
        cancel: Optional[threading.Event] = None,
        progress: Optional[Callable[[int, int], None]] = None,
    ) -> ScanResult:
        if not isinstance(options.profile, ScanProfile):
            raise ScanError(f"unknown scan profile: {options.profile!r}")
        network: Optional[ipaddress.IPv4Network] = None
        if options.iprange is not None:
            network, _ = _parse_range(options.iprange, options.max_hosts)
        elif options.profile is not ScanProfile.PASSIVE:
            raise ScanError("scan range is required for active profiles")
        if options.profile is not ScanProfile.PASSIVE and not self.attacker_ip:
            raise ScanError("attacker IP is required for active scans")
        if options.include_ipv6:
            raise ScanError("include_ipv6 is not implemented until Task 16")

        candidates = self._candidates(network) if network is not None else []
        with self._lock:
            if self._scanning:
                raise ScanError("a scan is already running")
            self._scanning = True

        state = _ScanState()
        stats = ScanStats(candidates=len(candidates))
        self.stats = stats
        known_before = {host.mac for host in self._registry.snapshot()}
        started = self._clock()
        arp_sub = self._bus.subscribe(PacketKind.ARP, self._make_arp_handler(state))
        try:
            if options.profile is ScanProfile.PASSIVE:
                self._passive_window(options.passive_duration, cancel, stats)
            else:
                self._seed_neighbors(network, state)
                self._active_sweep(
                    options.profile, candidates, state, stats, cancel, progress
                )
                if (
                    options.fingerprint
                    and options.profile is ScanProfile.BALANCED
                    and self._enricher is not None
                    and not stats.cancelled
                ):
                    self._enricher.probe_netbios(self._hosts_for(state, network))
        finally:
            arp_sub.cancel()
            stats.duration_seconds = self._clock() - started
            with self._lock:
                self._scanning = False

        with state.lock:
            stats.answered = len(state.answered_macs)
            stats.passive_discovered = len(
                state.seen_macs - state.answered_macs - known_before
            )
        return ScanResult(hosts=self._hosts_for(state, network), stats=stats)

    # ------------------------------------------------------------ internals
    def _candidates(self, network: ipaddress.IPv4Network) -> list[str]:
        excluded = {self.gateway_ip, self.attacker_ip}
        out: list[str] = []
        for address in network.hosts():
            if address.is_multicast or address.is_reserved or address.is_loopback:
                continue
            text = str(address)
            if text in excluded:
                continue
            out.append(text)
        return out

    def _is_self(self, mac: str) -> bool:
        return mac == self.local_mac

    def _make_arp_handler(self, state: _ScanState) -> Callable[[PacketFrame], None]:
        def handler(frame: PacketFrame) -> None:
            arp = frame.arp
            if arp is None or self._is_self(arp.sender_mac):
                return
            if arp.sender_ip in ("0.0.0.0", ""):
                return
            if arp.sender_ip in (self.gateway_ip, self.attacker_ip):
                return
            with state.lock:
                if arp.op == 2 and arp.sender_ip in state.pending:
                    state.pending.discard(arp.sender_ip)
                    state.answered_macs.add(arp.sender_mac)
                state.seen_macs.add(arp.sender_mac)
            try:
                self._registry.observe(
                    HostObservation(
                        mac=arp.sender_mac,
                        addresses=(HostAddress(4, arp.sender_ip),),
                        observed_at=self._clock(),
                    )
                )
            except (TypeError, ValueError):
                return

        return handler

    def _seed_neighbors(
        self, network: ipaddress.IPv4Network, state: _ScanState
    ) -> None:
        result = self._runner.run(
            ["ip", "neigh", "show", "dev", self.interface], root=False, timeout=5.0
        )
        if not result.ok:
            return
        now = self._clock()
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[1] != "lladdr":
                continue
            if parts[-1] in ("FAILED", "INCOMPLETE"):
                continue
            try:
                ip = ipaddress.IPv4Address(parts[0])
                mac = normalize_mac(parts[2])
            except ValueError:
                continue
            if ip not in network or str(ip) in (self.gateway_ip, self.attacker_ip):
                continue
            if self._is_self(mac):
                continue
            try:
                self._registry.observe(
                    HostObservation(
                        mac=mac,
                        addresses=(HostAddress(4, str(ip)),),
                        observed_at=now,
                    )
                )
            except (TypeError, ValueError):
                continue

    def _passive_window(
        self, duration: float, cancel: Optional[threading.Event], stats: ScanStats
    ) -> None:
        end = self._clock() + max(0.0, float(duration))
        while True:
            if cancel is not None and cancel.is_set():
                stats.cancelled = True
                return
            remaining = end - self._clock()
            if remaining <= 0:
                return
            self._sleep(min(POLL_STEP, remaining))

    def _active_sweep(
        self,
        profile: ScanProfile,
        candidates: list[str],
        state: _ScanState,
        stats: ScanStats,
        cancel: Optional[threading.Event],
        progress: Optional[Callable[[int, int], None]],
    ) -> None:
        order = list(candidates)
        if profile is ScanProfile.STEALTH:
            self._rng.shuffle(order)
        total = len(order)
        with state.lock:
            state.pending = set(order)
        last_report = [float("-inf")]

        def report(done: int) -> None:
            if progress is None:
                return
            now = self._clock()
            if now - last_report[0] >= PROGRESS_INTERVAL:
                last_report[0] = now
                progress(min(done, total), total)

        def pace() -> None:
            if profile is ScanProfile.STEALTH:
                self._sleep(self._rng.uniform(*STEALTH_JITTER))
            else:
                self._sleep(BALANCED_PACING)

        def cancelled() -> bool:
            if cancel is not None and cancel.is_set():
                stats.cancelled = True
            return stats.cancelled

        for ip in order:
            if cancelled():
                break
            self._send_probe(ip)
            stats.probed += 1
            pace()
            report(stats.probed)

        for attempt in range(MAX_RETRIES + 1):
            if cancelled():
                break
            if not self._await(RETRY_INTERVAL, state, cancel, stats):
                break
            if attempt == MAX_RETRIES:
                break
            with state.lock:
                missing = [ip for ip in order if ip in state.pending]
            if not missing:
                break
            for ip in missing:
                if cancelled():
                    break
                self._send_probe(ip)
                stats.retries += 1
                pace()

        if progress is not None and not stats.cancelled:
            progress(total, total)

    def _await(
        self,
        timeout: float,
        state: _ScanState,
        cancel: Optional[threading.Event],
        stats: ScanStats,
    ) -> bool:
        """Wait up to ``timeout``. False when cancelled or every address answered."""
        deadline = self._clock() + timeout
        while True:
            if cancel is not None and cancel.is_set():
                stats.cancelled = True
                return False
            with state.lock:
                if not state.pending:
                    return False
            remaining = deadline - self._clock()
            if remaining <= 0:
                return True
            self._sleep(min(POLL_STEP, remaining))

    def _send_probe(self, ip: str) -> None:
        self._bus.send_frame(
            serialize_arp_packet(
                self.local_mac,
                BROADCAST_MAC,
                self.attacker_ip,
                ip,
                operation=1,
            )
        )

    def _hosts_for(
        self, state: _ScanState, network: Optional[ipaddress.IPv4Network]
    ) -> tuple[Host, ...]:
        with state.lock:
            macs = set(state.answered_macs) | set(state.seen_macs)
        hosts: list[Host] = []
        for mac in macs:
            host = self._registry.get_by_mac(mac)
            if host is None or self._is_self(host.mac):
                continue
            if any(
                a.address in (self.gateway_ip, self.attacker_ip)
                for a in host.addresses
            ):
                continue
            if network is not None and not any(
                ipaddress.ip_address(a.address) in network
                for a in host.ipv4_addresses
            ):
                continue
            hosts.append(host)
        hosts.sort(key=_sort_key)
        return tuple(hosts)

    # ------------------------------------------------------------ public API
    def probe_host(self, host: Host, timeout: float = 1.0) -> bool:
        """Unicast ARP request to one known host; True when it answers with its MAC."""
        ipv4 = host.ipv4_addresses
        if not ipv4 or not self.attacker_ip:
            return False
        ip = ipv4[0].address
        if ip in (self.gateway_ip, self.attacker_ip) or self._is_self(host.mac):
            return False
        answered = threading.Event()

        def on_reply(frame: PacketFrame) -> None:
            arp = frame.arp
            if (
                arp is not None
                and arp.op == 2
                and arp.sender_ip == ip
                and arp.sender_mac == host.mac
            ):
                answered.set()

        sub = self._bus.subscribe(PacketKind.ARP, on_reply)
        try:
            self._bus.send_frame(
                serialize_arp_packet(
                    self.local_mac,
                    host.mac,
                    self.attacker_ip,
                    ip,
                    operation=1,
                )
            )
            return answered.wait(timeout)
        finally:
            sub.cancel()

    def start_background(self) -> None:
        with self._lock:
            if self._background_sub is not None:
                return
            self._background_sub = self._bus.subscribe(
                PacketKind.ARP, self._make_arp_handler(self._background_state)
            )

    def stop_background(self) -> None:
        with self._lock:
            sub, self._background_sub = self._background_sub, None
        if sub is not None:
            sub.cancel()


# --------------------------------------------------------------------- JSON
def _policy_summary(spec) -> dict[str, Any]:
    rate = getattr(spec, "rate", None)
    return {
        "kind": spec.kind.value,
        "rate": str(rate) if rate is not None else None,
    }


def render_scan_json(
    result: ScanResult, interface: str, gateway_ip: Optional[str]
) -> dict[str, Any]:
    hosts = []
    for host in result.hosts:
        hosts.append(
            {
                "mac": host.mac,
                "ipv4": [a.address for a in host.ipv4_addresses],
                "ipv6": [a.address for a in host.ipv6_addresses],
                "name": host.name,
                "name_source": (
                    host.name_source.value if host.name_source is not None else None
                ),
                "vendor": host.vendor,
                "state": host.state.value,
                "randomized_mac": host.randomized_mac,
                "policy": {
                    "upload": _policy_summary(host.policy_for(Direction.OUTGOING)),
                    "download": _policy_summary(host.policy_for(Direction.INCOMING)),
                },
            }
        )
    stats = result.stats
    return {
        "schema_version": SCHEMA_VERSION,
        "interface": interface,
        "gateway_ip": gateway_ip,
        "hosts": hosts,
        "stats": {
            "candidates": stats.candidates,
            "probed": stats.probed,
            "retries": stats.retries,
            "answered": stats.answered,
            "passive_discovered": stats.passive_discovered,
            "duration_seconds": round(stats.duration_seconds, 3),
            "cancelled": stats.cancelled,
            "truncated": stats.truncated,
        },
    }

"""NetworkRuntime: wires all components into a single object graph.

Start order: bus -> discovery/enricher -> monitor -> tracker -> watcher ->
controller -> load policy manager.
Shutdown is the reverse: policy_manager -> controller -> watcher -> tracker
-> monitor -> discovery/enricher -> bus.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from evillimiter.networking.command_runner import CommandRunner
from evillimiter.networking.controller import HostController
from evillimiter.networking.discovery import DiscoveryEngine
from evillimiter.networking.enrich import HostEnricher
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.limit import Limiter
from evillimiter.networking.monitor import BandwidthMonitor
from evillimiter.networking.packet_bus import PacketBus
from evillimiter.networking.policy import PolicyManager
from evillimiter.networking.policy_store import PolicyStore
from evillimiter.networking.scan import HostScanner
from evillimiter.networking.spoof import ARPSpoofer
from evillimiter.networking.tracker import MACAddressTracker
from evillimiter.networking.utils import (
    get_default_gateway,
    get_default_interface,
    get_default_netmask,
    get_interface_link_local_ipv6,
    get_local_ip,
    get_mac_by_ip,
    exists_interface,
    resolve_gateway_link_local_ipv6,
)
from evillimiter.networking.watch import HostWatcher

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PreflightReport:
    ok: bool
    missing_tools: tuple
    messages: tuple


class NetworkRuntime:
    """Owns every networking component; start/shutdown are idempotent."""

    def __init__(
        self,
        interface: str,
        gateway_ip: str,
        gateway_mac: str,
        attacker_ip: str,
        local_mac: str,
        *,
        state_dir: Optional[Path] = None,
        runner: Optional[CommandRunner] = None,
        socket_factory: Optional[Callable] = None,
        clock: Optional[Callable] = None,
        gateway_ipv6: Optional[str] = None,
        local_ipv6: Optional[str] = None,
    ) -> None:
        import time
        if clock is None:
            clock = time.time

        self._interface = interface
        self._gateway_ip = gateway_ip
        self._gateway_mac = gateway_mac
        self._attacker_ip = attacker_ip
        self._local_mac = local_mac
        self._state_dir = state_dir
        self._runner = runner or CommandRunner()
        self._socket_factory = socket_factory
        self._clock = clock
        self._lock = threading.RLock()
        self._started = False
        self._shut_down = False

        # --- components (constructed in create()) ---
        self._bus: Optional[PacketBus] = None
        self._registry: Optional[HostRegistry] = None
        self._scanner: Optional[HostScanner] = None
        self._discovery: Optional[DiscoveryEngine] = None
        self._enricher: Optional[HostEnricher] = None
        self._monitor: Optional[BandwidthMonitor] = None
        self._tracker: Optional[MACAddressTracker] = None
        self._watcher: Optional[HostWatcher] = None
        self._controller: Optional[HostController] = None
        self._policy_manager: Optional[PolicyManager] = None
        self._store: Optional[PolicyStore] = None
        self._spoofer: Optional[ARPSpoofer] = None
        self._limiter: Optional[Limiter] = None
        self.gateway_ipv6 = gateway_ipv6
        self.local_ipv6 = local_ipv6

    # -- factory ----------------------------------------------------------

    @classmethod
    def create(
        cls,
        interface: str,
        gateway_ip: str,
        gateway_mac: str,
        attacker_ip: str,
        *,
        state_dir: Optional[Path] = None,
        runner: Optional[CommandRunner] = None,
        socket_factory: Optional[Callable] = None,
    ) -> "NetworkRuntime":
        """Build and fully wire a NetworkRuntime.

        Resolves local/gateway IPv6 link-local addresses via utils helpers;
        missing values leave v6 MITM unavailable without crashing.
        """
        runner = runner or CommandRunner()

        # Resolve local MAC
        local_mac = cls._resolve_local_mac(interface)

        # Resolve IPv6 link-local addresses (best-effort)
        local_ipv6 = get_interface_link_local_ipv6(interface)
        gateway_ipv6 = None
        try:
            gateway_ipv6 = resolve_gateway_link_local_ipv6(interface, runner)
        except Exception:
            logger.debug("gateway link-local IPv6 not available")

        runtime = cls(
            interface,
            gateway_ip,
            gateway_mac,
            attacker_ip,
            local_mac,
            state_dir=state_dir,
            runner=runner,
            socket_factory=socket_factory,
            gateway_ipv6=gateway_ipv6,
            local_ipv6=local_ipv6,
        )
        runtime._build_components()
        return runtime

    @staticmethod
    def _resolve_local_mac(interface: str) -> str:
        """Resolve local MAC via /sys/class/net or return a placeholder."""
        try:
            with open(f"/sys/class/net/{interface}/address", "r") as f:
                return f.read().strip().lower()
        except (OSError, IOError):
            # Fallback: use netifaces if available, otherwise placeholder
            try:
                import netifaces
                for iface in netifaces.interfaces():
                    if iface == interface:
                        macs = netifaces.ifaddresses(interface).get(
                            netifaces.AF_LINK, []
                        )
                        if macs:
                            return macs[0]["address"].lower()
            except Exception:
                pass
            return "02:00:00:00:00:ff"

    def _build_components(self) -> None:
        """Wire all components in dependency order."""
        from evillimiter.networking.errors import PreflightError

        runner = self._runner
        iface = self._interface

        # 1. Packet bus
        self._bus = PacketBus(
            iface,
            local_mac=self._local_mac,
            socket_factory=self._socket_factory,
        )

        # 2. Registry (shared clock: time.time domain)
        import time as _time
        self._registry = HostRegistry(clock=_time.time)

        # 3. Discovery engine (passive observation)
        self._discovery = DiscoveryEngine(self._bus, self._registry)

        # 4. Enricher (SSDP/NetBIOS)
        self._enricher = HostEnricher(self._bus, self._registry)

        # 5. Bandwidth monitor
        self._monitor = BandwidthMonitor(
            iface,
            self._bus,
            local_mac=self._local_mac,
        )

        # 6. MAC tracker (bus-driven)
        self._tracker = MACAddressTracker(self._bus)

        # 7. Host scanner (registry-backed)
        self._scanner = HostScanner(
            iface,
            self._gateway_ip,
            self._attacker_ip,
            self._local_mac,
            self._bus,
            runner,
            self._registry,
            enricher=self._enricher,
        )

        # 8. Host watcher (bus-driven reconnect detection)
        self._watcher = HostWatcher(
            self._bus,
            self._registry,
            self._scanner,
        )

        # 9. Spoofer (ARP/NDP intercept)
        self._spoofer = ARPSpoofer(
            iface,
            self._gateway_ip,
            self._gateway_mac,
            local_mac=self._local_mac,
            gateway_ipv6=self.gateway_ipv6,
            local_ipv6=self.local_ipv6,
            monitor=self._monitor,
            socket_factory=self._socket_factory,
        )

        # 10. Limiter (firewall + tc)
        self._limiter = Limiter(
            iface,
            runner,
        )

        # 11. Host controller (serialized worker)
        self._controller = HostController(
            iface,
            self._gateway_ip,
            self._gateway_mac,
            self._attacker_ip,
            self._bus,
            self._registry,
            self._spoofer,
            self._limiter,
            self._monitor,
            self._tracker,
            self._watcher,
        )

        # 12. Policy store + manager
        self._store = PolicyStore(state_dir=self._state_dir)
        self._policy_manager = PolicyManager(
            self._store,
            self._controller,
            self._registry,
            self._monitor,
            protected=(self._gateway_ip, self._attacker_ip),
        )

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Start all components in order. Idempotent."""
        with self._lock:
            if self._started:
                return
            if self._shut_down:
                raise RuntimeError("runtime is shut down")
            self._started = True

        # bus
        self._bus.start()
        # discovery + enricher
        self._discovery.start()
        self._enricher.start()
        # monitor
        self._monitor.start()
        # tracker
        self._tracker.start()
        # watcher
        self._watcher.start()
        # controller (starts spoofer, tracker, watcher, monitor internally)
        self._controller.start()
        # policy manager: load persisted state + set as provider
        self._policy_manager.load()
        self._controller.set_policy_provider(self._policy_manager)

    def shutdown(self) -> None:
        """Stop all components in reverse order. Idempotent."""
        with self._lock:
            if self._shut_down:
                return
            self._shut_down = True

        # policy manager: persist before stopping
        try:
            self._policy_manager.shutdown()
        except Exception:
            logger.exception("policy manager shutdown failed")

        # controller (stops spoofer, limiter, monitor, tracker, bus)
        try:
            self._controller.shutdown()
        except Exception:
            logger.exception("controller shutdown failed")

        # watcher
        try:
            self._watcher.stop()
        except Exception:
            logger.exception("watcher stop failed")

        # tracker
        try:
            self._tracker.stop()
        except Exception:
            logger.exception("tracker stop failed")

        # monitor
        try:
            self._monitor.stop()
        except Exception:
            logger.exception("monitor stop failed")

        # enricher
        try:
            self._enricher.stop()
        except Exception:
            logger.exception("enricher stop failed")

        # discovery
        try:
            self._discovery.stop()
        except Exception:
            logger.exception("discovery stop failed")

        # bus (controller shutdown already stops it, but be safe)
        try:
            self._bus.stop()
        except Exception:
            logger.exception("bus stop failed")

    def preflight(self) -> PreflightReport:
        """Check required tools are available before starting."""
        missing = []
        messages = []

        # Check required binaries
        import shutil
        for tool in ("tc", "iptables", "ipset"):
            if shutil.which(tool) is None:
                missing.append(tool)
                messages.append(f"missing required tool: {tool}")

        ok = len(missing) == 0
        return PreflightReport(ok=ok, missing_tools=tuple(missing), messages=tuple(messages))

    @property
    def ipv6_mitm_available(self) -> bool:
        """True when both gateway and local link-local IPv6 are known."""
        return bool(self.gateway_ipv6 and self.local_ipv6)

    # -- component accessors ------------------------------------------------

    @property
    def bus(self) -> PacketBus:
        return self._bus

    @property
    def registry(self) -> HostRegistry:
        return self._registry

    @property
    def scanner(self) -> HostScanner:
        return self._scanner

    @property
    def discovery(self) -> DiscoveryEngine:
        return self._discovery

    @property
    def enricher(self) -> HostEnricher:
        return self._enricher

    @property
    def monitor(self) -> BandwidthMonitor:
        return self._monitor

    @property
    def spoofer(self) -> ARPSpoofer:
        return self._spoofer

    @property
    def limiter(self) -> Limiter:
        return self._limiter

    @property
    def tracker(self) -> MACAddressTracker:
        return self._tracker

    @property
    def watcher(self) -> HostWatcher:
        return self._watcher

    @property
    def controller(self) -> HostController:
        return self._controller

    @property
    def policy_manager(self) -> PolicyManager:
        return self._policy_manager

    @property
    def store(self) -> PolicyStore:
        return self._store

    @property
    def interface(self) -> str:
        return self._interface

    @property
    def gateway_ip(self) -> str:
        return self._gateway_ip

    @property
    def gateway_mac(self) -> str:
        return self._gateway_mac

    @property
    def attacker_ip(self) -> str:
        return self._attacker_ip

    @property
    def local_mac(self) -> str:
        return self._local_mac

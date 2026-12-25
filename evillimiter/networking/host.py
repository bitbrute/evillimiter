import time
import hashlib
from enum import Enum
from typing import Optional
from evillimiter.console.io import IO


class HostState(Enum):
    """Host connection state tracking for anti-MAC-randomization."""

    ACTIVE = "active"  # Currently visible on network
    GHOST = "ghost"  # Disconnected but monitored for auto-reblock
    STALE = "stale"  # Inactive beyond grace period


class Host(object):
    """
    Enhanced Host tracking with DHCP fingerprinting and ghost state.

    Architecture:
    - dhcp_fingerprint: Hash of DHCP Option 55 (Parameter Request List)
    - ghost_state: Tracks disconnected hosts for auto-reblock on reconnect
    - last_seen: Timestamp for grace period before marking as stale
    """

    def __init__(self, ip, mac, name):
        self.ip = ip
        self.mac = mac
        self.name = name
        self.vendor = None  # MAC OUI vendor information
        self.spoofed = False
        self.limited = False
        self.blocked = False
        self.watched = False

        # PHASE 2: Anti-MAC-Randomization & Ghost Tracking
        self.dhcp_fingerprint: Optional[str] = None  # Hash of Option 55
        self.state = HostState.ACTIVE
        self.last_seen = time.time()
        self.ghost_lock_enabled = False  # Auto-reblock on reconnect if True
        self.ipv6_link_local: Optional[str] = None  # IPv6 LL address for NDP

        # WATCH / telemetry context (Layer 7 + bandwidth correlation)
        self.watch_domain: Optional[str] = None
        self.watch_activity: Optional[str] = None
        self.watch_bandwidth: Optional[str] = None
        self.watch_protocol: Optional[str] = None
        self.watch_last_seen: float = 0.0
        self.watch_source_ip: Optional[str] = None

    def set_dhcp_fingerprint(self, option_55_bytes: bytes) -> None:
        """
        Extract and hash DHCP Option 55 (Parameter Request List).
        This OS signature persists even if MAC address changes.

        Args:
            option_55_bytes: Raw bytes from DHCP Option 55 field
        """
        if option_55_bytes:
            self.dhcp_fingerprint = hashlib.sha256(option_55_bytes).hexdigest()

    def mark_as_ghost(self) -> None:
        """Mark host as temporarily disconnected (will auto-reblock on reconnect)."""
        self.state = HostState.GHOST
        self.last_seen = time.time()

    def mark_active(self) -> None:
        """Mark host as active (reconnected from ghost state)."""
        self.state = HostState.ACTIVE
        self.last_seen = time.time()

    def update_watch_context(
        self,
        domain: Optional[str] = None,
        bandwidth: Optional[str] = None,
        activity: Optional[str] = None,
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> None:
        """Store live watch telemetry on the host object."""
        if domain:
            self.watch_domain = domain
        if bandwidth:
            self.watch_bandwidth = bandwidth
        if activity:
            self.watch_activity = activity
        if protocol:
            self.watch_protocol = protocol
        if source_ip:
            self.watch_source_ip = source_ip

        self.watch_last_seen = time.time()

    def watch_summary(self) -> str:
        """Compact UI-friendly summary for watch dashboard."""
        domain = self.watch_domain or "-"
        bandwidth = self.watch_bandwidth or "0B"
        activity = self.watch_activity or "Idle"
        return f"{bandwidth} - {activity}: {domain}"

    def is_stale(self, grace_period: int = 300) -> bool:
        """
        Check if ghost host has exceeded grace period (default 5 min).

        Args:
            grace_period: Seconds before marking as stale
        """
        if self.state == HostState.GHOST:
            return time.time() - self.last_seen > grace_period
        return False

    def __eq__(self, other):
        return isinstance(other, Host) and self.mac == other.mac

    def __hash__(self):
        return hash(self.mac)

    def pretty_status(self):
        if self.state == HostState.GHOST:
            return "{}Ghost{}".format(IO.Fore.YELLOW, IO.Style.RESET_ALL)
        elif self.limited:
            return "{}Limited{}".format(IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL)
        elif self.blocked:
            return "{}Blocked{}".format(IO.Fore.RED, IO.Style.RESET_ALL)
        else:
            return "Free"

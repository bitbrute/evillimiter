"""MAC address tracker driven by the shared PacketBus.

Watches ARP traffic for tracked MAC addresses and reports IP moves so the
controller can reconcile firewall/spoof state. No socket and no thread are
created here: the bus owns capture.

Callback contract: callbacks run on the bus dispatch thread and must not
block (no subprocess, network I/O or sleep). Kernel work belongs on the
HostController worker.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from typing import Callable, Optional

from evillimiter.networking.host import Host
from evillimiter.networking.packet_bus import PacketFrame, PacketKind, Subscription

logger = logging.getLogger(__name__)

_ARP_OP_REQUEST = 1
_ARP_OP_REPLY = 2
_ZERO_IPV4 = ipaddress.IPv4Address("0.0.0.0")


def _mac_key(mac: str) -> Optional[bytes]:
    """Return 6-byte key for a colon MAC string, or None if malformed."""
    try:
        parts = mac.split(":")
        if len(parts) != 6:
            return None
        return bytes(int(part, 16) for part in parts)
    except (AttributeError, ValueError, TypeError):
        return None


class MACAddressTracker:
    """Track host MACs on ARP traffic and report IPv4 moves.

    ``callback(host, old_ip, new_ip)`` fires immediately for every distinct
    IP move. An announcement equal to the tracked IP is a no-op.
    """

    def __init__(self, bus) -> None:
        self._bus = bus
        self._lock = threading.Lock()
        self._records: dict[bytes, dict] = {}
        self._subscription: Optional[Subscription] = None

    def start(self) -> None:
        with self._lock:
            if self._subscription is not None:
                return
            self._subscription = self._bus.subscribe(PacketKind.ARP, self._on_frame)

    def stop(self) -> None:
        with self._lock:
            subscription = self._subscription
            self._subscription = None
        if subscription is not None:
            subscription.cancel()

    def add_host(
        self,
        host: Host,
        callback: Callable[[Host, str, str], None],
    ) -> None:
        key = _mac_key(host.mac)
        if key is None:
            raise ValueError(f"invalid MAC address: {host.mac!r}")
        with self._lock:
            self._records[key] = {
                "host": host,
                "current_ip": host.ip,
                "callback": callback,
            }

    def remove_host(self, host: Host) -> None:
        key = _mac_key(host.mac)
        if key is None:
            return
        with self._lock:
            self._records.pop(key, None)

    def current_ip(self, host: Host) -> Optional[str]:
        """Latest IP this tracker has accepted for ``host`` (None if untracked)."""
        key = _mac_key(host.mac)
        if key is None:
            return None
        with self._lock:
            record = self._records.get(key)
            return None if record is None else record["current_ip"]

    def _on_frame(self, frame: PacketFrame) -> None:
        arp = frame.arp
        if arp is None or arp.op not in (_ARP_OP_REQUEST, _ARP_OP_REPLY):
            return

        key = _mac_key(arp.sender_mac)
        if key is None:
            return

        try:
            new_ip = ipaddress.IPv4Address(arp.sender_ip)
        except (ValueError, TypeError):
            return
        if new_ip == _ZERO_IPV4:
            return
        new_ip_text = str(new_ip)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                return
            old_ip = record["current_ip"]
            if new_ip_text == old_ip:
                return
            record["current_ip"] = new_ip_text
            host = record["host"]
            callback = record["callback"]

        try:
            callback(host, old_ip, new_ip_text)
        except Exception as exc:
            logger.error("[Tracker] callback error for %s: %s", host.mac, exc)


class MACTrackingCallback:
    """Deprecated pass-through kept only so the menu imports until Task 21.

    Logs the move and does nothing else. It does not mutate Host (``Host.ip``
    is read-only). Reconciliation belongs to the HostController.
    """

    def __init__(self, *_args, **_kwargs) -> None:
        pass

    def on_ip_change(self, host, old_ip, new_ip):
        logger.warning("[*] MAC %s moved from %s to %s", host.mac, old_ip, new_ip)

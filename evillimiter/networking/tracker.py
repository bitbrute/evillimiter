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
import time
from typing import Callable, Optional

from evillimiter.networking.host import Host
from evillimiter.networking.packet_bus import PacketFrame, PacketKind, Subscription

logger = logging.getLogger(__name__)

DEBOUNCE_SECONDS = 0.25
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

    ``callback(host, old_ip, new_ip)`` fires once per accepted move. Repeated
    announcements of the current IP are ignored. A move arriving within
    ``DEBOUNCE_SECONDS`` of the last callback for that host is suppressed and
    is not recorded, so the next announcement after the window applies it.
    """

    def __init__(
        self,
        bus,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._bus = bus
        self._clock = clock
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
                "last_fired": None,
            }

    def remove_host(self, host: Host) -> None:
        key = _mac_key(host.mac)
        if key is None:
            return
        with self._lock:
            self._records.pop(key, None)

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

        now = self._clock()
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return
            old_ip = record["current_ip"]
            if new_ip_text == old_ip:
                return
            last = record["last_fired"]
            if last is not None and now - last < DEBOUNCE_SECONDS:
                return
            record["current_ip"] = new_ip_text
            record["last_fired"] = now
            host = record["host"]
            callback = record["callback"]

        try:
            callback(host, old_ip, new_ip_text)
        except Exception as exc:
            logger.error("[Tracker] callback error for %s: %s", host.mac, exc)


class MACTrackingCallback:
    """Deprecated: kept only so the menu still imports until Task 21 rewrites it.

    Do not use in new code. The controller owns reconciliation.
    """

    def __init__(
        self,
        arp_spoofer,
        limiter,
        bandwidth_monitor,
        host_watcher,
        packet_injector_starter,
        packet_injector_stopper,
    ) -> None:
        self.arp_spoofer = arp_spoofer
        self.limiter = limiter
        self.bandwidth_monitor = bandwidth_monitor
        self.host_watcher = host_watcher
        self.packet_injector_starter = packet_injector_starter
        self.packet_injector_stopper = packet_injector_stopper
        self._lock = threading.Lock()

    def on_ip_change(self, host, old_ip, new_ip):
        with self._lock:
            try:
                logger.warning(
                    "[*] MAC {} moved from {} to {}. Adjusting block...".format(
                        host.mac, old_ip, new_ip
                    )
                )
                try:
                    self.packet_injector_stopper(host)
                except Exception:
                    pass
                host.ip = new_ip
                try:
                    self.bandwidth_monitor.update_host_ip(host, old_ip, new_ip)
                except Exception:
                    pass
                try:
                    self.packet_injector_starter(host)
                except Exception:
                    pass
                logger.info("[*] Block continued on new IP: {}".format(new_ip))
            except Exception as e:
                logger.error("[!] Error handling IP change: {}".format(str(e)))

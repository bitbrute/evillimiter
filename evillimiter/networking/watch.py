"""Passive DNS watch and targeted re-probing for watched hosts.

The watcher never sweeps a subnet. It observes DNS queries from watched hosts
on the shared ``PacketBus``, reacts to registry address changes, and probes
only individual hosts that are watched, STALE or GHOST, with per-host backoff.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Optional

from evillimiter.networking.host import HostState, HostUpdateKind, normalize_mac
from evillimiter.networking.packet_bus import PacketKind

logger = logging.getLogger(__name__)

_PROBE_TICK_INTERVAL = 1.0


@dataclass(frozen=True)
class WatchLogEntry:
    timestamp: float
    host_mac: str
    domain: str
    activity: str
    source_ip: Optional[str] = None


class HostWatcher:
    def __init__(
        self,
        bus,
        registry,
        scanner,
        *,
        clock: Callable[[], float] = time.monotonic,
        log_limit: int = 100,
        probe_backoff: tuple[float, ...] = (5.0, 10.0, 30.0),
        on_reconnect: Optional[Callable[[object, str, str], None]] = None,
    ) -> None:
        if isinstance(log_limit, bool) or not isinstance(log_limit, int) or log_limit < 1:
            raise ValueError("log_limit must be a positive integer")
        if not probe_backoff or any(step <= 0 for step in probe_backoff):
            raise ValueError("probe_backoff must contain positive delays")
        self._bus = bus
        self._registry = registry
        self._scanner = scanner
        self._clock = clock
        self._backoff = tuple(float(step) for step in probe_backoff)
        self._on_reconnect = on_reconnect

        self._lock = threading.Lock()
        self._watched: dict[str, object] = {}
        self._log: deque[WatchLogEntry] = deque(maxlen=log_limit)
        # mac -> [next_due, consecutive_failures]
        self._probe_state: dict[str, list[float]] = {}
        self._probe_thread: Optional[threading.Thread] = None

        self._started = False
        self._frame_sub = None
        self._timer_sub = None
        self._listener_sub = None

    # -- watch set ---------------------------------------------------------

    def add(self, host) -> None:
        with self._lock:
            self._watched[host.mac] = host
        host.watched = True

    def remove(self, host) -> None:
        with self._lock:
            self._watched.pop(host.mac, None)
            self._probe_state.pop(host.mac, None)
        host.watched = False

    # -- log ---------------------------------------------------------------

    def log_snapshot(self) -> tuple[WatchLogEntry, ...]:
        with self._lock:
            return tuple(self._log)

    @property
    def log_list(self) -> list[WatchLogEntry]:
        return list(self.log_snapshot())

    def _append(self, entry: WatchLogEntry) -> None:
        with self._lock:
            self._log.append(entry)

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
        self._frame_sub = self._bus.subscribe(PacketKind.DNS, self._on_dns)
        self._timer_sub = self._bus.add_timer(_PROBE_TICK_INTERVAL, self._probe_tick)
        self._listener_sub = self._registry.add_listener(self._on_registry_update)

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            subs = (self._frame_sub, self._timer_sub, self._listener_sub)
            self._frame_sub = self._timer_sub = self._listener_sub = None
            self._probe_state.clear()
        for sub in subs:
            if sub is not None:
                sub.cancel()

    # -- DNS -----------------------------------------------------------------

    @staticmethod
    def _classify_domain_activity(domain: str) -> str:
        """Map common domains into a friendly activity label."""
        domain = (domain or "").lower()
        streaming = ("googlevideo.com", "youtube.com", "netflix.com", "twitch.tv", "spotify.com", "primevideo.com")
        gaming = ("moonton.com", "roblox.com", "steamcommunity.com", "steampowered.com", "epicgames.com", "riotgames.com", "garena.com")
        chat = ("discord.com", "whatsapp.net", "telegram.org", "messenger.com")

        if any(item in domain for item in streaming):
            return "Streaming"
        if any(item in domain for item in gaming):
            return "Gaming"
        if any(item in domain for item in chat):
            return "Chat"
        return "Browsing"

    def _watched_for_frame(self, frame):
        with self._lock:
            hosts = list(self._watched.values())
        try:
            src_mac = normalize_mac(frame.ethernet.src_mac)
        except (TypeError, ValueError):
            src_mac = None
        src_ip = frame.ipv4.src_ip if frame.ipv4 is not None else None
        for host in hosts:
            if src_mac is not None and host.mac == src_mac:
                return host, src_ip
        if src_ip is not None:
            for host in hosts:
                if any(addr.address == src_ip for addr in host.ipv4_addresses):
                    return host, src_ip
        return None, None

    def _on_dns(self, frame) -> None:
        message = frame.dns
        if message is None or message.is_response or not message.questions:
            return
        host, src_ip = self._watched_for_frame(frame)
        if host is None:
            return
        domain = message.questions[0].name.rstrip(".")
        if not domain:
            return
        self._append(
            WatchLogEntry(
                timestamp=float(self._clock()),
                host_mac=host.mac,
                domain=domain,
                activity=self._classify_domain_activity(domain),
                source_ip=src_ip,
            )
        )

    # -- reconnection ------------------------------------------------------

    @staticmethod
    def _primary_ipv4(addresses) -> Optional[str]:
        for address in addresses:
            if address.family == 4:
                return address.address
        return None

    def _on_registry_update(self, update) -> None:
        if update.kind not in (HostUpdateKind.UPDATED, HostUpdateKind.ADDRESSES):
            return
        with self._lock:
            if update.host.mac not in self._watched:
                return
        # The registry keeps previous addresses on change, so the new IP is the
        # first IPv4 that was not present before; the old IP is the previous primary.
        old_ip = self._primary_ipv4(update.old_addresses)
        previous = set(update.old_addresses)
        fresh = tuple(a for a in update.new_addresses if a not in previous)
        new_ip = self._primary_ipv4(fresh)
        if old_ip is None or new_ip is None or old_ip == new_ip:
            return
        self.record_reconnection(update.host, old_ip, new_ip)
        if self._on_reconnect is not None:
            self._on_reconnect(update.host, old_ip, new_ip)

    def record_reconnection(self, host, old_ip: str, new_ip: str) -> None:
        self._append(
            WatchLogEntry(
                timestamp=float(self._clock()),
                host_mac=host.mac,
                domain=f"{old_ip} -> {new_ip}",
                activity="Reconnected",
                source_ip=new_ip,
            )
        )

    # -- targeted probing ----------------------------------------------------

    def _probe_targets(self) -> list:
        with self._lock:
            targets = {mac: host for mac, host in self._watched.items()}
        for host in self._registry.snapshot():
            if host.state in (HostState.STALE, HostState.GHOST):
                targets.setdefault(host.mac, host)
        return list(targets.values())

    def _probe_tick(self) -> None:
        """Bus timer: pick due hosts and hand them to a worker thread.

        ``probe_host`` waits for ARP replies delivered by the bus itself, so it
        must never run on the bus thread.
        """
        now = float(self._clock())
        targets = self._probe_targets()
        due = []
        with self._lock:
            if not self._started:
                return
            if self._probe_thread is not None and self._probe_thread.is_alive():
                return  # previous round still running; pick up due hosts next tick
            live = {host.mac for host in targets}
            for mac in list(self._probe_state):
                if mac not in live:
                    del self._probe_state[mac]
            for host in targets:
                state = self._probe_state.setdefault(host.mac, [now, 0.0])
                if now >= state[0]:
                    state[0] = float("inf")  # in flight until the worker reports
                    due.append(host)
            if not due:
                return
            self._probe_thread = threading.Thread(
                target=self._run_probes, args=(due,), daemon=True
            )
            self._probe_thread.start()

    def _run_probes(self, hosts) -> None:
        for host in hosts:
            with self._lock:
                if not self._started:
                    return
            try:
                answered = bool(self._scanner.probe_host(host))
            except Exception:
                logger.warning("targeted probe failed for %s", host.mac, exc_info=True)
                answered = False
            now = float(self._clock())
            with self._lock:
                state = self._probe_state.get(host.mac)
                if state is None:
                    continue
                if answered:
                    state[1] = 0.0
                    delay = self._backoff[0]
                else:
                    state[1] += 1.0
                    delay = self._backoff[min(int(state[1]) - 1, len(self._backoff) - 1)]
                state[0] = now + delay

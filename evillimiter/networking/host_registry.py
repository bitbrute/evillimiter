"""MAC-keyed host registry with latest-wins address ownership and events."""

from __future__ import annotations

import ipaddress
import logging
import math
import threading
import time
from typing import Any, Callable, Optional

from evillimiter.networking.host import (
    Host,
    HostObservation,
    HostState,
    HostUpdate,
    HostUpdateKind,
    normalize_mac,
)
from evillimiter.networking.packet_bus import Subscription
from evillimiter.networking.packet_parser import ip_int
from evillimiter.networking.policy_model import HostAddress


logger = logging.getLogger(__name__)


def _validate_non_negative(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{name} must be a non-negative finite number: {value!r}")
    return float(value)


def _coerce_now(now: Any) -> float:
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be a finite number: {now!r}")
    value = float(now)
    if not math.isfinite(value):
        raise ValueError(f"now must be a finite number: {now!r}")
    return value


def _key_for_address(address: HostAddress) -> tuple[int, int]:
    return (address.family, ip_int(address.address))


def _key_from_input(value: Any) -> Optional[tuple[int, int]]:
    if isinstance(value, HostAddress):
        return _key_for_address(value)
    if isinstance(value, str):
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            return None
        if getattr(parsed, "scope_id", None) is not None:
            return None
        return (parsed.version, int(parsed))
    if isinstance(value, tuple) and len(value) == 2:
        family, address = value
        if family not in (4, 6):
            return None
        if isinstance(address, int) and not isinstance(address, bool):
            return (int(family), address)
        if isinstance(address, str):
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                return None
            if parsed.version != family:
                return None
            return (int(family), int(parsed))
    return None


def _host_sort_key(host: Host) -> tuple[int, int, int, str]:
    if host.addresses:
        primary = host.addresses[0]
        return (0, primary.family, ip_int(primary.address), host.mac)
    return (1, 0, 0, host.mac)


# Default cap for new-host admission (matches scan.py MAX_CANDIDATES).
MAX_HOSTS = 4096


class HostRegistry:
    """Thread-safe ownership index and event source for normalized hosts.

    The registry only records observed state; it never runs kernel commands or
    imports controller/limiter components.
    """

    def __init__(self, *, clock: Callable[[], float] = time.time,
                 max_hosts: int = MAX_HOSTS) -> None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        if max_hosts < 1:
            raise ValueError("max_hosts must be a positive integer")
        self._clock = clock
        self._lock = threading.RLock()
        self._max_hosts = max_hosts
        self._dropped_admissions = 0
        self._hosts: dict[str, Host] = {}
        self._owners: dict[tuple[int, int], str] = {}
        self._listeners: list[Subscription] = []

    # Lookups ------------------------------------------------------------------

    def get_by_mac(self, mac: str) -> Optional[Host]:
        try:
            normalized = normalize_mac(mac)
        except (TypeError, ValueError):
            return None
        with self._lock:
            return self._hosts.get(normalized)

    def get_by_address(self, address: Any) -> Optional[Host]:
        key = _key_from_input(address)
        if key is None:
            return None
        with self._lock:
            owner_mac = self._owners.get(key)
            if owner_mac is None:
                return None
            return self._hosts.get(owner_mac)

    def snapshot(self) -> tuple[Host, ...]:
        with self._lock:
            hosts = list(self._hosts.values())
        hosts.sort(key=_host_sort_key)
        return tuple(hosts)

    def address_index(self) -> dict[tuple[int, int], Host]:
        with self._lock:
            result: dict[tuple[int, int], Host] = {}
            for key in sorted(self._owners):
                host = self._hosts.get(self._owners[key])
                if host is not None:
                    result[key] = host
            return result

    def address_index_snapshot(self) -> dict[tuple[int, int], Host]:
        return self.address_index()

    # Listeners ----------------------------------------------------------------

    def add_listener(self, callback: Callable[[HostUpdate], None]) -> Subscription:
        if not callable(callback):
            raise TypeError("listener must be callable")
        subscription = Subscription(
            callback=callback,
            on_cancel=self._remove_listener,
        )
        with self._lock:
            self._listeners.append(subscription)
        return subscription

    def _remove_listener(self, subscription: Subscription) -> None:
        with self._lock:
            try:
                self._listeners.remove(subscription)
            except ValueError:
                pass

    def _dispatch(self, updates: list[HostUpdate]) -> None:
        if not updates:
            return
        with self._lock:
            listeners = [
                subscription
                for subscription in self._listeners
                if subscription.active
            ]
        if not listeners:
            return
        for update in updates:
            for subscription in listeners:
                if not subscription.active:
                    continue
                try:
                    subscription.callback(update)
                except Exception:
                    logger.warning(
                        "host registry listener failed for %s event",
                        update.kind.value,
                        exc_info=True,
                    )

    @property
    def dropped_admissions(self) -> int:
        """Count of new-MAC observations refused by the admission cap."""
        with self._lock:
            return self._dropped_admissions

    # Observation --------------------------------------------------------------

    def observe(self, obs: HostObservation) -> HostUpdate:
        if not isinstance(obs, HostObservation):
            raise TypeError("observe requires a HostObservation")
        updates: list[HostUpdate] = []
        with self._lock:
            now = (
                float(obs.observed_at)
                if obs.observed_at is not None
                else _coerce_now(self._clock())
            )
            mac = obs.mac
            host = self._hosts.get(mac)
            is_new = host is None
            if is_new and len(self._hosts) >= self._max_hosts:
                # I2: cap new-MAC admission at self._max_hosts; known MACs
                # still update. Drop and count refused admissions.
                self._dropped_admissions += 1
                return None
            if is_new:
                old_snapshot: tuple[HostAddress, ...] = ()
                host = Host(
                    mac,
                    (),
                    state=HostState.ACTIVE,
                    first_seen=now,
                    last_seen=now,
                )
            else:
                old_snapshot = tuple(host.addresses)

            assert host is not None

            # Compute phase: decide ownership moves without touching state.
            # An address moves only when the incoming observation is not older
            # than the current owner's observation of it (equal time moves).
            claimed: list[HostAddress] = []
            evicted: dict[str, list[HostAddress]] = {}
            for address in obs.addresses:
                owner_mac = self._owners.get(_key_for_address(address))
                if owner_mac is None or owner_mac == mac:
                    claimed.append(address)
                    continue
                previous = self._hosts.get(owner_mac)
                if previous is None:
                    claimed.append(address)
                    continue
                owner_seen = previous.address_last_seen(address)
                if owner_seen is not None and now < owner_seen:
                    continue  # stale claim: owner keeps the address
                claimed.append(address)
                evicted.setdefault(owner_mac, []).append(address)

            # Mutate phase.
            conflicts: list[HostUpdate] = []
            for owner_mac, addresses in evicted.items():
                previous = self._hosts[owner_mac]
                previous_before = tuple(previous.addresses)
                previous.remove_addresses(addresses, now)
                previous_after = tuple(previous.addresses)
                if previous_after != previous_before:
                    conflicts.append(
                        HostUpdate(
                            HostUpdateKind.ADDRESSES,
                            previous,
                            previous_before,
                            previous_after,
                            reason="address_conflict",
                        )
                    )
            for address in claimed:
                self._owners.pop(_key_for_address(address), None)

            host.add_addresses(claimed, now)
            for address in claimed:
                self._owners[_key_for_address(address)] = mac
            if is_new:
                self._hosts[mac] = host

            host.last_seen = now
            host.state = HostState.ACTIVE

            if obs.name is not None:
                host.merge_name(obs.name, obs.name_source)
            if obs.vendor:
                host.vendor = obs.vendor
            if obs.fingerprint is not None:
                host.merge_fingerprint(obs.fingerprint)

            new_snapshot = tuple(host.addresses)
            if is_new:
                kind = HostUpdateKind.NEW
                reason = "address_conflict" if conflicts else "observed"
                old_for_primary = ()
            elif new_snapshot != old_snapshot:
                kind = HostUpdateKind.ADDRESSES
                reason = "address_conflict" if conflicts else "addresses_changed"
                old_for_primary = old_snapshot
            else:
                kind = HostUpdateKind.UPDATED
                reason = "observed"
                old_for_primary = old_snapshot

            primary_update = HostUpdate(
                kind,
                host,
                old_for_primary,
                new_snapshot,
                reason=reason,
            )
            updates = [*conflicts, primary_update]

        self._dispatch(updates)
        return primary_update

    # Lifecycle ----------------------------------------------------------------

    def mark_gone(self, mac: str) -> Optional[HostUpdate]:
        try:
            normalized = normalize_mac(mac)
        except (TypeError, ValueError):
            return None
        update: Optional[HostUpdate] = None
        with self._lock:
            host = self._hosts.get(normalized)
            if host is None or host.state is HostState.GHOST:
                return None
            host.state = HostState.GHOST
            snapshot = tuple(host.addresses)
            update = HostUpdate(
                HostUpdateKind.GONE,
                host,
                snapshot,
                snapshot,
                reason="mark_gone",
            )
        self._dispatch([update])
        return update

    def sweep_states(
        self,
        now: float,
        *,
        active_timeout: float = 120.0,
        ghost_timeout: float = 600.0,
    ) -> list[HostUpdate]:
        current = _coerce_now(now)
        active = _validate_non_negative(active_timeout, "active_timeout")
        ghost = _validate_non_negative(ghost_timeout, "ghost_timeout")
        if ghost < active:
            raise ValueError("ghost_timeout must be >= active_timeout")

        updates: list[HostUpdate] = []
        with self._lock:
            hosts = list(self._hosts.values())
            hosts.sort(key=_host_sort_key)
            for host in hosts:
                if host.state is HostState.GHOST:
                    continue
                idle = current - host.last_seen
                snapshot = tuple(host.addresses)
                if idle >= ghost:
                    host.state = HostState.GHOST
                    updates.append(
                        HostUpdate(
                            HostUpdateKind.GONE,
                            host,
                            snapshot,
                            snapshot,
                            reason="ghost_timeout",
                        )
                    )
                elif host.state is HostState.ACTIVE and idle >= active:
                    host.state = HostState.STALE
                    updates.append(
                        HostUpdate(
                            HostUpdateKind.UPDATED,
                            host,
                            snapshot,
                            snapshot,
                            reason="active_timeout",
                        )
                    )
        self._dispatch(updates)
        return updates

    def prune_addresses(
        self, now: float, *, ttl: float = 900.0
    ) -> list[HostUpdate]:
        current = _coerce_now(now)
        timeout = _validate_non_negative(ttl, "ttl")
        updates: list[HostUpdate] = []
        with self._lock:
            hosts = list(self._hosts.values())
            hosts.sort(key=_host_sort_key)
            for host in hosts:
                old_snapshot = tuple(host.addresses)
                if not old_snapshot:
                    continue
                removed = host.prune_addresses(current, ttl=timeout)
                if not removed:
                    continue
                for address in removed:
                    key = _key_for_address(address)
                    if self._owners.get(key) == host.mac:
                        self._owners.pop(key, None)
                new_snapshot = tuple(host.addresses)
                updates.append(
                    HostUpdate(
                        HostUpdateKind.ADDRESSES,
                        host,
                        old_snapshot,
                        new_snapshot,
                        reason="address_ttl",
                    )
                )
        self._dispatch(updates)
        return updates

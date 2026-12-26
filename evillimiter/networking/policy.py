"""PolicyManager: effective policy precedence, TTL, schedule, quota, groups,
whitelist, monopoly and undo.

This module never runs kernel commands itself; it talks to the
HostController through its ``call`` / ``apply_effective`` / ``free``
protocol and persists state through :class:`PolicyStore`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence

from evillimiter.networking.errors import PolicyApplyError
from evillimiter.networking.host import Host
from evillimiter.networking.policy_model import (
    Direction,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.policy_store import (
    PolicyStore,
    PolicyStoreData,
    StoredBinding,
    WhitelistEntry,
)

_NONE = PolicySpec.none()
UNDO_LIMIT = 20


@dataclass(frozen=True)
class EffectivePolicy:
    upload: PolicySpec
    download: PolicySpec
    reason: dict = field(default_factory=dict)


def _directions(direction: Direction) -> tuple[Direction, ...]:
    direction = Direction(direction)
    if direction is Direction.BOTH:
        return (Direction.OUTGOING, Direction.INCOMING)
    if direction is Direction.NONE:
        return ()
    return (direction,)


class PolicyManager:
    """Computes and applies effective host policies through the controller."""

    def __init__(
        self,
        store: PolicyStore,
        controller,
        registry,
        monitor,
        *,
        clock: Callable[[], float] = time.time,
        protected: Sequence[str] = (),
    ) -> None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._store = store
        self._controller = controller
        self._registry = registry
        self._monitor = monitor
        self._clock = clock
        self._protected = {str(a) for a in protected}

        # session state, keyed by normalized MAC
        self._manual: dict[str, dict[Direction, PolicySpec]] = {}
        self._monopoly: bool = False
        self._monopoly_excludes: set[str] = set()
        self._quota: dict[tuple[str, Direction], tuple[Any, int, bool]] = {}
        # persisted bindings cache (mirrors store until reloaded)
        self._bindings: list[StoredBinding] = []
        self._groups: dict[str, frozenset[str]] = {}
        self._whitelist: list[WhitelistEntry] = []
        self._mismatch_audited: set[tuple[str, Optional[str]]] = set()
        self._undo_stack: list[dict] = []

    # -- load / shutdown ------------------------------------------------------

    def load(self) -> None:
        data = self._store.load()
        self._bindings = list(data.bindings)
        self._groups = dict(data.groups)
        self._whitelist = list(data.whitelist)
        self._quota.clear()
        self._mismatch_audited.clear()

    def shutdown(self) -> None:
        self._persist_store()
        self._quota.clear()

    # -- store helpers --------------------------------------------------------

    @property
    def store(self) -> PolicyStore:
        return self._store

    def _persist_store(self) -> None:
        data = PolicyStoreData(
            bindings=tuple(self._bindings),
            groups=dict(self._groups),
            whitelist=tuple(self._whitelist),
        )
        self._store.save(data)

    def _audit(self, action: str, target: str, direction, policy, result: str, detail: str = "") -> None:
        self._store.append_audit(
            {
                "action": action,
                "target": target,
                "direction": int(direction) if direction is not None else None,
                "policy": policy,
                "result": result,
                "detail": detail,
            }
        )

    # -- protection / whitelist ------------------------------------------------

    def _whitelisted(self, host: Host) -> bool:
        for entry in self._whitelist:
            if entry.kind == "mac" and entry.value.lower() == host.mac:
                return True
            if entry.kind == "fingerprint":
                fp = host.fingerprint
                if fp is not None and fp.dhcp_hash == entry.value:
                    return True
            if entry.kind == "ip":
                for address in host.addresses:
                    if address.address == entry.value:
                        return True
        for address in host.addresses:
            if address.address in self._protected:
                return True
        if host.ip is not None and host.ip in self._protected:
            return True
        return False

    def _protected_host(self, host: Host) -> bool:
        for address in host.addresses:
            if address.address in self._protected:
                return True
        if host.ip is not None and host.ip in self._protected:
            return True
        return False

    # -- bindings / fingerprint ------------------------------------------------

    def _binding_specs(self, host: Host, now: float) -> dict[Direction, PolicySpec]:
        """Persisted binding spec per direction, honouring TTL/schedule/fingerprint guard."""
        result: dict[Direction, PolicySpec] = {}
        now = float(now)
        for binding in self._bindings:
            if binding.mac != host.mac:
                continue
            targets = _directions(binding.direction)
            if binding.spec.expires_at is not None and now >= binding.spec.expires_at:
                for d in targets:
                    result.setdefault(d, _NONE)
                continue
            if binding.spec.schedule is not None and not binding.spec.schedule.active_at(now):
                for d in targets:
                    result.setdefault(d, _NONE)
                continue
            spec = binding.spec
            fp = host.fingerprint
            if binding.dhcp_hash is not None:
                host_hash = fp.dhcp_hash if fp is not None else None
                if host_hash != binding.dhcp_hash:
                    for d in targets:
                        result.setdefault(d, _NONE)
                    continue
            for d in targets:
                result[d] = spec
        return result

    def _fingerprint_mismatch(self, host: Host) -> Optional[tuple[str, Optional[str]]]:
        for binding in self._bindings:
            if binding.mac != host.mac or binding.dhcp_hash is None:
                continue
            fp = host.fingerprint
            host_hash = fp.dhcp_hash if fp is not None else None
            if host_hash != binding.dhcp_hash:
                return (host.mac, binding.dhcp_hash)
        return None

    # -- quota ------------------------------------------------------------------

    def _quota_total(self, host: Host, direction: Direction, spec: PolicySpec) -> int:
        snapshot = self._monitor.snapshot(host)
        if snapshot is None:
            return 0
        if direction is Direction.OUTGOING:
            return int(snapshot.upload_total.value)
        return int(snapshot.download_total.value)

    def _quota_exceeded(self, key: tuple[str, Direction], host: Host, direction: Direction, spec: PolicySpec, now: float) -> bool:
        state = self._quota.get(key)
        if state is None:
            return False
        _spec_id, _baseline, overridden = state
        if overridden:
            return True
        current = self._quota_total(host, direction, spec)
        if current > _baseline + spec.quota_bytes:
            self._quota[key] = (_spec_id, _baseline, True)
            self._audit(
                "quota_exceeded",
                host.mac,
                direction,
                "block",
                "switched",
                f"baseline={_baseline} quota={spec.quota_bytes}",
            )
            return True
        return False

    def _quota_baseline(self, host: Host, direction: Direction, spec: PolicySpec) -> None:
        if spec.quota_bytes is None:
            return
        key = (host.mac, direction)
        snapshot = self._monitor.snapshot(host)
        if snapshot is None:
            baseline = 0
        elif direction is Direction.OUTGOING:
            baseline = int(snapshot.upload_total.value)
        else:
            baseline = int(snapshot.download_total.value)
        self._quota[key] = (id(spec), baseline, False)

    def _quota_clear(self, host: Host, directions: Sequence[Direction]) -> None:
        for d in directions:
            self._quota.pop((host.mac, d), None)

    # -- effective evaluation ---------------------------------------------------

    def evaluate(self, host: Host, now: Optional[float] = None) -> EffectivePolicy:
        now = self._clock() if now is None else float(now)
        per_dir: dict[Direction, tuple[PolicySpec, str]] = {}
        for d in (Direction.OUTGOING, Direction.INCOMING):
            per_dir[d] = self._effective_for(host, d, now)
        return EffectivePolicy(
            upload=per_dir[Direction.OUTGOING][0],
            download=per_dir[Direction.INCOMING][0],
            reason={d: reason for d, (_, reason) in per_dir.items()},
        )

    def _effective_for(self, host: Host, direction: Direction, now: float) -> tuple[PolicySpec, str]:
        if self._whitelisted(host):
            return _NONE, "whitelist"
        # quota block override (highest policy source above bindings)
        manual = self._manual.get(host.mac, {}).get(direction)
        persisted = self._binding_specs(host, now).get(direction)
        limit_spec = manual if manual is not None else persisted
        if (
            limit_spec is not None
            and limit_spec.kind is PolicyKind.LIMIT
            and limit_spec.quota_bytes is not None
            and self._quota_exceeded((host.mac, direction), host, direction, limit_spec, now)
        ):
            return PolicySpec(PolicyKind.BLOCK), "quota"
        if manual is not None:
            spec, reason = self._gate_spec(manual, now)
            return spec, reason
        if persisted is not None:
            spec, reason = self._gate_spec(persisted, now)
            if reason != "none":
                return spec, reason
            return spec, "persisted"
        if self._monopoly and not self._monopoly_host_excluded(host):
            return PolicySpec(PolicyKind.BLOCK), "monopoly"
        return _NONE, "none"

    def _gate_spec(self, spec: PolicySpec, now: float) -> tuple[PolicySpec, str]:
        if spec.kind is PolicyKind.NONE:
            return _NONE, "none"
        if spec.expires_at is not None and now >= spec.expires_at:
            return _NONE, "expired"
        if spec.schedule is not None and not spec.schedule.active_at(now):
            return _NONE, "inactive"
        return spec, "manual"

    def _monopoly_host_excluded(self, host: Host) -> bool:
        if host.mac in self._monopoly_excludes:
            return True
        return self._whitelisted(host)

    # -- commands ----------------------------------------------------------------

    def apply_command(
        self,
        hosts: Sequence[Host],
        direction: Direction,
        spec: PolicySpec,
        *,
        persist: bool = False,
    ) -> None:
        dirs = _directions(direction)
        now = self._clock()
        for host in hosts:
            if self._whitelisted(host):
                raise PolicyApplyError(f"whitelisted/protected host {host.mac} cannot be policed")
            if spec.kind is not PolicyKind.NONE and self._protected_host(host):
                raise PolicyApplyError(f"gateway/attacker host {host.mac} cannot be policed")
        if not hosts:
            return

        before = {host.mac: {d: host.policy_for(d) for d in dirs} for host in hosts}
        bind_before = list(self._bindings)
        self._controller.call(lambda: self._apply_hosts(hosts, dirs, spec, persist, now))
        for host in hosts:
            self._audit(
                "apply",
                host.mac,
                direction,
                spec.kind.value,
                "ok",
                "persisted" if persist else "manual",
            )
            self._record_undo(
                host,
                dirs,
                {d: before[host.mac][d] for d in dirs},
                spec,
                persist,
                now,
                bind_before,
            )

    def _apply_hosts(
        self,
        hosts: Sequence[Host],
        dirs: tuple[Direction, ...],
        spec: PolicySpec,
        persist: bool,
        now: float,
    ) -> None:
        applied: list[tuple[Host, dict[Direction, PolicySpec]]] = []
        try:
            for host in hosts:
                prev = {d: host.policy_for(d) for d in dirs}
                for d in dirs:
                    self._controller.apply_effective(host, d, spec)
                self._manual.setdefault(host.mac, {})
                for d in dirs:
                    self._manual[host.mac][d] = spec
                if spec.quota_bytes is not None:
                    for d in dirs:
                        self._quota_baseline(host, d, spec)
                applied.append((host, prev))
        except BaseException:
            for host, prev in applied:
                for d in dirs:
                    try:
                        self._controller.apply_effective(host, d, prev[d])
                    except Exception:
                        pass
                for d in dirs:
                    self._manual.get(host.mac, {}).pop(d, None)
            raise
        if persist:
            for host in hosts:
                for d in dirs:
                    self._upsert_binding(host.mac, None, d, spec, now)
            self._persist_store()

    def _upsert_binding(
        self,
        mac: str,
        dhcp_hash: Optional[str],
        direction: Direction,
        spec: PolicySpec,
        now: float,
    ) -> None:
        created = now
        for i, existing in enumerate(self._bindings):
            if existing.mac == mac and existing.direction is direction:
                replacement = StoredBinding(
                    mac=mac,
                    dhcp_hash=dhcp_hash,
                    direction=direction,
                    spec=spec,
                    created_at=existing.created_at,
                    updated_at=now,
                )
                self._bindings[i] = replacement
                return
        self._bindings.append(
            StoredBinding(
                mac=mac,
                dhcp_hash=dhcp_hash,
                direction=direction,
                spec=spec,
                created_at=created,
                updated_at=now,
            )
        )

    def clear_command(
        self,
        hosts: Sequence[Host],
        direction: Direction,
        *,
        remove_persisted: bool = True,
    ) -> None:
        dirs = _directions(direction)
        now = self._clock()
        for host in hosts:
            self._audit("free", host.mac, direction, "none", "ok")
        before = {host.mac: {d: host.policy_for(d) for d in dirs} for host in hosts}
        bind_before = list(self._bindings)
        self._controller.call(
            lambda: self._clear_hosts(hosts, dirs, remove_persisted)
        )
        for host in hosts:
            self._record_undo(
                host,
                dirs,
                before[host.mac],
                _NONE,
                remove_persisted,
                now,
                bind_before,
            )

    def _clear_hosts(
        self,
        hosts: Sequence[Host],
        dirs: tuple[Direction, ...],
        remove_persisted: bool,
    ) -> None:
        for host in hosts:
            self._quota_clear(host, dirs)
            manual = self._manual.get(host.mac, {})
            for d in dirs:
                manual.pop(d, None)
                self._controller.free(host, d)
            if remove_persisted:
                self._bindings = [
                    b
                    for b in self._bindings
                    if not (b.mac == host.mac and b.direction in dirs)
                ]
                self._persist_store()

    # -- undo ----------------------------------------------------------------------

    def _record_undo(
        self,
        host: Host,
        dirs: tuple[Direction, ...],
        before: dict[Direction, PolicySpec],
        after: PolicySpec,
        persisted: bool,
        now: float,
        bind_before: Optional[list] = None,
    ) -> None:
        self._undo_stack.append(
            {
                "mac": host.mac,
                "dirs": list(dirs),
                "before": dict(before),
                "after": after,
                "persisted": persisted,
                "now": now,
                "bind_before": bind_before,
            }
        )
        if len(self._undo_stack) > UNDO_LIMIT:
            self._undo_stack.pop(0)

    def undo(self) -> bool:
        if not self._undo_stack:
            return False
        record = self._undo_stack.pop()
        host = self._registry.get_by_mac(record["mac"])
        before = record["before"]
        if host is not None:
            for d in record["dirs"]:
                spec = before[d]
                if record["persisted"]:
                    manual = self._manual.get(host.mac, {})
                    if manual.get(d) is record["after"]:
                        manual.pop(d, None)
                self._controller.apply_effective(host, d, spec)
        bind_before = record.get("bind_before")
        if bind_before is not None:
            kept = [b for b in self._bindings if b.mac != record["mac"] or b.direction not in record["dirs"]]
            prior = [b for b in bind_before if b.mac == record["mac"] and b.direction in record["dirs"]]
            self._bindings = kept + prior
            self._persist_store()
        self._audit("undo", record["mac"], None, "none", "ok", "restored")
        return True

    # -- discovery / lost / tick -----------------------------------------------------

    def handle_discovery(self, host: Host) -> None:
        now = self._clock()
        key = self._fingerprint_mismatch(host)
        if key is not None and key not in self._mismatch_audited:
            self._mismatch_audited.add(key)
            self._audit(
                "fingerprint_mismatch",
                host.mac,
                None,
                "none",
                "inactive",
                "hash mismatch keeps binding stored but inactive",
            )
        eff = self.evaluate(host, now)
        self._apply_if_changed(host, eff, now)

    def handle_lost(self, host: Host) -> None:
        now = self._clock()
        self._controller.free(host, Direction.BOTH)
        for d in (Direction.OUTGOING, Direction.INCOMING):
            self._manual.get(host.mac, {}).pop(d, None)
        self._audit("lost", host.mac, None, "none", "ok", "active enforcement cleared")

    def tick(self, now: Optional[float] = None) -> None:
        now = self._clock() if now is None else float(now)
        # TTL expiry: remove expired persisted bindings
        expired = [
            b
            for b in self._bindings
            if b.spec.expires_at is not None and now >= b.spec.expires_at
        ]
        if expired:
            for binding in expired:
                self._bindings.remove(binding)
                self._quota.pop((binding.mac, binding.direction), None)
                self._audit(
                    "expired",
                    binding.mac,
                    binding.direction,
                    binding.spec.kind.value,
                    "ok",
                    f"expires_at={binding.spec.expires_at}",
                )
            self._persist_store()
        for host in self._registry.snapshot():
            key = self._fingerprint_mismatch(host)
            if key is not None and key not in self._mismatch_audited:
                self._mismatch_audited.add(key)
                self._audit(
                    "fingerprint_mismatch",
                    host.mac,
                    None,
                    "none",
                    "inactive",
                    "hash mismatch keeps binding stored but inactive",
                )
            eff = self.evaluate(host, now)
            self._apply_if_changed(host, eff, now)

    def _apply_if_changed(self, host: Host, eff: EffectivePolicy, now: float) -> None:
        current_up = host.policy_for(Direction.OUTGOING)
        current_down = host.policy_for(Direction.INCOMING)
        if not self._specs_equal(current_up, eff.upload):
            self._controller.apply_effective(host, Direction.OUTGOING, eff.upload)
            if eff.upload.quota_bytes is not None:
                self._quota_baseline(host, Direction.OUTGOING, eff.upload)
        if not self._specs_equal(current_down, eff.download):
            self._controller.apply_effective(host, Direction.INCOMING, eff.download)
            if eff.download.quota_bytes is not None:
                self._quota_baseline(host, Direction.INCOMING, eff.download)
        manual = self._manual.get(host.mac, {})
        for d in (Direction.OUTGOING, Direction.INCOMING):
            if self._whitelisted(host):
                manual.pop(d, None)

    @staticmethod
    def _specs_equal(a: PolicySpec, b: PolicySpec) -> bool:
        if a is b:
            return True
        return (
            a.kind is b.kind
            and a.rate == b.rate
            and a.profile is b.profile
            and a.expires_at == b.expires_at
            and a.quota_bytes == b.quota_bytes
            and (a.schedule is None) == (b.schedule is None)
        )

    # -- whitelist / groups / monopoly -------------------------------------------------

    def whitelist_add(self, entry: WhitelistEntry) -> None:
        if entry not in self._whitelist:
            self._whitelist.append(entry)
            self._persist_store()
            self._audit("whitelist_add", entry.value, None, "none", "ok", entry.kind)

    def whitelist_remove(self, entry: WhitelistEntry) -> None:
        if entry in self._whitelist:
            self._whitelist.remove(entry)
            self._persist_store()
            self._audit("whitelist_remove", entry.value, None, "none", "ok", entry.kind)

    def whitelist_list(self) -> list[WhitelistEntry]:
        return list(self._whitelist)

    def group_create(self, name: str) -> None:
        if name not in self._groups:
            self._groups[name] = frozenset()
            self._persist_store()
            self._audit("group_create", name, None, "none", "ok")

    def group_delete(self, name: str) -> None:
        if name in self._groups:
            del self._groups[name]
            self._persist_store()
            self._audit("group_delete", name, None, "none", "ok")

    def group_add(self, name: str, macs: Sequence[str]) -> None:
        if name not in self._groups:
            self.group_create(name)
        current = set(self._groups[name])
        current.update(macs)
        self._groups[name] = frozenset(current)
        self._persist_store()
        self._audit("group_add", name, None, "none", "ok", ",".join(macs))

    def group_remove(self, name: str, macs: Sequence[str]) -> None:
        if name not in self._groups:
            return
        current = set(self._groups[name])
        current.difference_update(macs)
        self._groups[name] = frozenset(current)
        self._persist_store()
        self._audit("group_remove", name, None, "none", "ok", ",".join(macs))

    def group_list(self) -> dict[str, frozenset[str]]:
        return dict(self._groups)

    def expand_group(self, name: str, hosts: Sequence[Host]) -> list[Host]:
        members = self._groups.get(name, frozenset())
        result = []
        for host in hosts:
            if host.mac in members:
                result.append(host)
        return result

    def expand_targets(self, tokens: Sequence[str], hosts: Sequence[Host]) -> tuple[list[Host], ...]:
        expanded = []
        for token in tokens:
            if token.startswith("@"):
                expanded.extend(self.expand_group(token[1:], hosts))
        return tuple(expanded)

    def set_monopoly(self, enabled: bool, excludes: Sequence[str] = ()) -> None:
        self._monopoly = bool(enabled)
        self._monopoly_excludes = {str(e) for e in excludes}
        self._audit(
            "monopoly",
            "*" if enabled else "off",
            None,
            "block" if enabled else "none",
            "ok",
            ",".join(self._monopoly_excludes),
        )
        for host in self._registry.snapshot():
            eff = self.evaluate(host)
            self._apply_if_changed(host, eff, self._clock())

    # -- audit / inspection -------------------------------------------------------

    def audit(self, limit: int = 50) -> list[dict]:
        return self._store.read_audit(limit)


"""Transactional directional limiter.

Each host keeps independent upload (OUTGOING) and download (INCOMING) slots.
A slot is either a block (owned ipset membership) or a limit (owned tc class +
mark). Every mutation is one transaction: new tc shapes are added first, then
one firewall membership batch, then old shapes are removed. Any failure rolls
the transaction back and leaves the recorded state unchanged.
"""

from __future__ import annotations

import dataclasses
from collections import Counter
from dataclasses import dataclass
from typing import Optional, Sequence

from evillimiter.networking.command_runner import CommandRunner
from evillimiter.networking.errors import PolicyApplyError, PreflightError
from evillimiter.networking.firewall import (
    FirewallBackend,
    MembershipChange,
    make_firewall_backend,
)
from evillimiter.networking.host import Host
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    LimitProfile,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.traffic_control import TcController
from evillimiter.networking.utils import BitRate

__all__ = ["AppliedPolicy", "HostKernelState", "Limiter", "Direction"]

_SINGLE = (Direction.OUTGOING, Direction.INCOMING)


@dataclass(frozen=True)
class AppliedPolicy:
    kind: PolicyKind
    rate: Optional[BitRate]
    profile: LimitProfile
    addresses: frozenset[HostAddress]
    limit_id: Optional[int]


@dataclass(frozen=True)
class HostKernelState:
    upload: Optional[AppliedPolicy] = None
    download: Optional[AppliedPolicy] = None

    def slot(self, direction: Direction) -> Optional[AppliedPolicy]:
        return self.upload if direction == Direction.OUTGOING else self.download

    def with_slot(self, direction: Direction, policy: Optional[AppliedPolicy]) -> "HostKernelState":
        if direction == Direction.OUTGOING:
            return dataclasses.replace(self, upload=policy)
        return dataclasses.replace(self, download=policy)

    @property
    def empty(self) -> bool:
        return self.upload is None and self.download is None


def _directions(direction: Direction) -> tuple[Direction, ...]:
    try:
        resolved = Direction(direction)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid direction: {direction!r}") from exc
    if resolved is Direction.NONE:
        return ()
    return tuple(d for d in _SINGLE if resolved & d)


def _same(a: Optional[AppliedPolicy], b: Optional[AppliedPolicy]) -> bool:
    if a is None or b is None:
        return a is b
    rate_a = a.rate.rate if a.rate is not None else None
    rate_b = b.rate.rate if b.rate is not None else None
    return (
        a.kind is b.kind
        and rate_a == rate_b
        and a.profile is b.profile
        and a.addresses == b.addresses
    )


def _sorted_addresses(addresses) -> list[HostAddress]:
    return sorted(addresses, key=lambda a: (a.family, a.address))


class Limiter:
    def __init__(
        self,
        interface: str,
        runner=None,
        *,
        firewall: Optional[FirewallBackend] = None,
        tc: Optional[TcController] = None,
    ) -> None:
        self.interface = interface
        self._runner = runner if runner is not None else CommandRunner()
        self._firewall = firewall if firewall is not None else make_firewall_backend(self._runner)
        self._tc = tc if tc is not None else TcController(interface, self._runner)
        self._states: dict[str, HostKernelState] = {}

    # -- public API -----------------------------------------------------

    def preflight(self) -> None:
        pre = self._firewall.preflight()
        if any(b in pre.missing for b in ("iptables", "ip6tables")):
            raise PreflightError(f"missing required binaries: {', '.join(pre.missing)}")
        self._firewall.ensure_rules()
        self._tc.ensure_root()

    def state(self, host: Host) -> HostKernelState:
        return self._states.get(host.mac, HostKernelState())

    def apply(self, host: Host, direction: Direction, spec: PolicySpec) -> None:
        self.apply_many([host], direction, spec)

    def apply_many(self, hosts: Sequence[Host], direction: Direction, spec: PolicySpec) -> None:
        if not isinstance(spec, PolicySpec):
            raise TypeError("spec must be a PolicySpec")
        directions = _directions(direction)
        macs = [host.mac for host in hosts]
        duplicates = sorted({m for m in macs if macs.count(m) > 1})
        if duplicates:
            raise ValueError(f"duplicate host in batch: {', '.join(duplicates)}")
        edits = []
        for host in hosts:
            if spec.kind is PolicyKind.NONE:
                new = None
            else:
                if not host.addresses:
                    raise ValueError(f"host {host.mac} has no addresses")
                new = AppliedPolicy(
                    kind=spec.kind,
                    rate=spec.rate,
                    profile=spec.profile,
                    addresses=frozenset(host.addresses),
                    limit_id=None,
                )
            for d in directions:
                edits.append((host.mac, d, new))
        self._transact(edits)

    def clear(self, host: Host, direction: Direction) -> None:
        self.apply_many([host], direction, PolicySpec.none())

    def refresh_addresses(
        self, host: Host, old: Sequence[HostAddress], new: Sequence[HostAddress]
    ) -> None:
        old_set = frozenset(old)
        new_set = frozenset(new)
        current = self.state(host)
        edits = []
        for d in _SINGLE:
            slot = current.slot(d)
            if slot is None:
                continue
            addresses = (slot.addresses - old_set) | new_set
            if addresses == slot.addresses:
                continue
            replacement = (
                dataclasses.replace(slot, addresses=addresses, limit_id=None) if addresses else None
            )
            edits.append((host.mac, d, replacement))
        self._transact(edits)

    def cleanup(self) -> None:
        edits = [
            (mac, d, None)
            for mac, st in self._states.items()
            for d in _SINGLE
            if st.slot(d) is not None
        ]
        self._transact(edits)
        self._firewall.remove_owned_rules()
        self._firewall.destroy_owned_sets()
        self._tc.cleanup_owned()

    # -- transaction internals -----------------------------------------

    def _counts(self, states: dict[str, HostKernelState]) -> Counter:
        """Refcount per (set_name, address) over all active block slots."""
        counts: Counter = Counter()
        for st in states.values():
            for d in _SINGLE:
                slot = st.slot(d)
                if slot is None or slot.kind is not PolicyKind.BLOCK:
                    continue
                for addr in slot.addresses:
                    counts[(self._firewall.set_name(d, addr.family), addr.address)] += 1
        return counts

    def _membership_diff(self, old: Counter, new: Counter) -> list[MembershipChange]:
        adds = sorted(set(new) - set(old))
        dels = sorted(set(old) - set(new))
        return [MembershipChange(s, a, True) for s, a in adds] + [
            MembershipChange(s, a, False) for s, a in dels
        ]

    def _transact(self, edits) -> None:
        if not edits:
            return
        # Pure planning: final policy per (mac, direction); only changed slots touch the kernel.
        planned: dict[str, HostKernelState] = {}
        changed: list[tuple[str, Direction, Optional[AppliedPolicy]]] = []
        replaced: list[tuple[str, Direction, AppliedPolicy]] = []
        for mac, d, new in edits:
            current = planned.get(mac, self._states.get(mac, HostKernelState()))
            old = current.slot(d)
            if new is None and old is None:
                continue
            if new is not None and _same(old, new):
                continue
            if old is not None and old.kind is PolicyKind.LIMIT:
                replaced.append((mac, d, old))
            planned[mac] = current.with_slot(d, new)
            changed.append((mac, d, new))
        if not planned:
            return

        added: list[tuple[int, list[HostAddress], Direction, object, LimitProfile]] = []
        new_states = dict(self._states)
        changes: list[MembershipChange] = []
        try:
            # 1. allocate and add shapes only for changed LIMIT slots (rolled back on failure)
            for mac, d, policy in changed:
                if policy is None or policy.kind is not PolicyKind.LIMIT:
                    continue
                limit_id = self._tc.allocate_id()
                addresses = _sorted_addresses(policy.addresses)
                try:
                    self._tc.add_shape(limit_id, addresses, d, policy.rate, policy.profile)
                except Exception:
                    self._tc.release_id(limit_id)
                    raise
                added.append((limit_id, addresses, d, policy.rate, policy.profile))
                planned[mac] = planned[mac].with_slot(
                    d, dataclasses.replace(policy, limit_id=limit_id)
                )
            for mac, st in planned.items():
                new_states[mac] = st
            new_states = {mac: st for mac, st in new_states.items() if not st.empty}

            # 2. one firewall membership batch
            changes = self._membership_diff(self._counts(self._states), self._counts(new_states))
            if changes:
                self._firewall.apply_membership(changes)
        except Exception as exc:
            undo_failures = self._unwind_shapes(added)
            raise self._wrap("policy apply", exc, undo_failures) from exc

        # 3. remove replaced shapes; a failed removal leaves kernel state unknown
        try:
            for mac, d, old in replaced:
                self._tc.remove_shape(old.limit_id, _sorted_addresses(old.addresses), d, old.profile)
        except Exception as exc:
            undo_failures = self._unwind_shapes(added)
            if changes:
                inverse = [MembershipChange(c.set_name, c.address, not c.add) for c in changes]
                try:
                    self._firewall.apply_membership(inverse)
                except Exception as undo_exc:
                    undo_failures.append(f"membership revert failed: {undo_exc}")
            detail = "; ".join(undo_failures)
            raise PolicyApplyError(
                f"state unknown: removing replaced limit failed: {exc}"
                + (f"; {detail}" if detail else "")
            ) from exc

        self._states = new_states

    def _unwind_shapes(self, added) -> list[str]:
        failures: list[str] = []
        for limit_id, addresses, d, rate, profile in reversed(added):
            try:
                self._tc.remove_shape(limit_id, addresses, d, profile)
            except Exception as exc:
                failures.append(f"could not remove limit {limit_id}: {exc}")
                self._tc.release_id(limit_id)
        return failures

    @staticmethod
    def _wrap(what: str, exc: Exception, undo_failures: list[str]) -> PolicyApplyError:
        message = f"{what} failed"
        if isinstance(exc, PolicyApplyError):
            message = f"{what}: {exc}"
        else:
            message = f"{what} failed: {exc}"
        if undo_failures:
            message += "; partial rollback, state may have diverged: " + "; ".join(undo_failures)
        return PolicyApplyError(message)

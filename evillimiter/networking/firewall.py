"""Transactional directional firewall backend (ipset sets or per-IP rules).

Every kernel command is an argv list; stdin is used only for ``ipset restore``.
Owned rules carry the ``evillimiter-v2`` comment and live in FORWARD.
"""

from __future__ import annotations

import abc
import ipaddress
import re
import shutil
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence

from evillimiter.networking.errors import CommandResult, PolicyApplyError, PreflightError
from evillimiter.networking.policy_model import Direction

COMMENT = "evillimiter-v2"
CHAIN = "FORWARD"
_SET_NAME_RE = re.compile(r"^evillimiter_v2_block(6?)_(in|out)$")
# -C/-D on a missing rule and ipset destroy on a missing set: exact wording.
_RULE_ABSENT_MARKS = ("does not exist", "does a matching rule exist")
_SET_ABSENT_MARK = "The set with the given name does not exist"
_REJECT_TCP = ("-p", "tcp", "-m", "comment", "--comment", COMMENT, "-j", "REJECT", "--reject-with", "tcp-reset")
_REJECT_ANY = ("-m", "comment", "--comment", COMMENT, "-j", "REJECT")
_REQUIRED_BINARIES = ("iptables", "ip6tables", "ipset")


@dataclass(frozen=True)
class FirewallSetNames:
    out4: str = "evillimiter_v2_block_out"
    in4: str = "evillimiter_v2_block_in"
    out6: str = "evillimiter_v2_block6_out"
    in6: str = "evillimiter_v2_block6_in"

    def all(self) -> tuple[str, ...]:
        return (self.out4, self.in4, self.out6, self.in6)


@dataclass(frozen=True)
class MembershipChange:
    set_name: str
    address: str
    add: bool

    def __post_init__(self) -> None:
        if not isinstance(self.set_name, str) or not _SET_NAME_RE.match(self.set_name):
            raise ValueError(f"not an owned set name: {self.set_name!r}")
        try:
            parsed = ipaddress.ip_address(self.address)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid IP address: {self.address!r}") from exc
        set_family = 6 if _SET_NAME_RE.match(self.set_name).group(1) else 4
        if parsed.version != set_family:
            raise ValueError(
                f"address {self.address!r} is IPv{parsed.version}, set {self.set_name!r} is IPv{set_family}"
            )
        if not isinstance(self.add, bool):
            raise ValueError("add must be bool")


@dataclass(frozen=True)
class FirewallPreflight:
    missing: tuple[str, ...]
    ipset_ok: bool
    ipv6_ok: bool


class FirewallBackend(abc.ABC):
    def __init__(self, runner, which: Callable[[str], Optional[str]] = shutil.which) -> None:
        self._runner = runner
        self._which = which

    def preflight(self) -> FirewallPreflight:
        missing = tuple(b for b in _REQUIRED_BINARIES if self._which(b) is None)
        return FirewallPreflight(
            missing=missing,
            ipset_ok="ipset" not in missing,
            ipv6_ok="ip6tables" not in missing,
        )

    @abc.abstractmethod
    def set_name(self, direction: Direction, family: int) -> str: ...

    @abc.abstractmethod
    def ensure_rules(self) -> None: ...

    @abc.abstractmethod
    def apply_membership(self, changes: Sequence[MembershipChange]) -> None: ...

    @abc.abstractmethod
    def snapshot(self, sets: Iterable[str]) -> dict[str, frozenset[str]]: ...

    @abc.abstractmethod
    def restore_snapshot(self, snapshot: dict[str, frozenset[str]]) -> None: ...

    @abc.abstractmethod
    def remove_owned_rules(self) -> None: ...

    @abc.abstractmethod
    def destroy_owned_sets(self) -> None: ...

    @abc.abstractmethod
    def list_owned_rules(self) -> tuple[tuple[str, ...], ...]: ...

    def _run(self, argv: Sequence[str], input_text: Optional[str] = None) -> CommandResult:
        return self._runner.run(list(argv), root=True, input_text=input_text)

    def _fail(self, what: str, result: CommandResult) -> PolicyApplyError:
        detail = result.stderr.strip() or result.stdout.strip()
        message = f"{what} failed (exit {result.returncode})"
        return PolicyApplyError(f"{message}: {detail}" if detail else message)

    def _rolled_back(self, what: str, result: CommandResult, undo_failures: list[str]) -> PolicyApplyError:
        if undo_failures:
            return PolicyApplyError(
                f"{what}; partial rollback, state may have diverged from policy: "
                + "; ".join(undo_failures)
            )
        return self._fail(f"{what}; rolled back", result)


def _rule_absent(result: CommandResult) -> bool:
    return not result.ok and any(m in (result.stderr or "") for m in _RULE_ABSENT_MARKS)


def _family_binary(family: int) -> str:
    return "ip6tables" if family == 6 else "iptables"


def _set_meta(names: FirewallSetNames) -> dict[str, tuple[int, str]]:
    """Map owned set name -> (family, match flag). OUTGOING=src, INCOMING=dst."""
    return {
        names.out4: (4, "src"),
        names.in4: (4, "dst"),
        names.out6: (6, "src"),
        names.in6: (6, "dst"),
    }


class IpSetFirewallBackend(FirewallBackend):
    """Batch backend: one hash:ip set per direction/family plus two REJECT rules each."""

    def __init__(
        self,
        runner,
        names: FirewallSetNames = FirewallSetNames(),
        which: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        super().__init__(runner, which)
        self._names = names
        self._meta = _set_meta(names)

    def set_name(self, direction: Direction, family: int) -> str:
        if family not in (4, 6):
            raise ValueError("family must be 4 or 6")
        if direction not in (Direction.OUTGOING, Direction.INCOMING):
            raise ValueError("direction must be OUTGOING or INCOMING")
        n = self._names
        if direction == Direction.OUTGOING:
            return n.out4 if family == 4 else n.out6
        return n.in4 if family == 4 else n.in6

    def _specs(self) -> list[tuple[str, ...]]:
        """Owned rule specs as (binary, *match-args). Order: tcp reset then generic reject."""
        specs: list[tuple[str, ...]] = []
        for set_name, (family, match) in self._meta.items():
            binary = _family_binary(family)
            specs.append((binary, "-m", "set", "--match-set", set_name, match, *_REJECT_TCP))
            specs.append((binary, "-m", "set", "--match-set", set_name, match, *_REJECT_ANY))
        return specs

    def list_owned_rules(self) -> tuple[tuple[str, ...], ...]:
        return tuple(self._specs())

    def _create_sets(self) -> None:
        for set_name, (family, _match) in self._meta.items():
            inet = "inet6" if family == 6 else "inet"
            argv = ("ipset", "create", set_name, "hash:ip", "family", inet, "-exist")
            result = self._run(argv)
            if not result.ok:
                raise self._fail(f"creating ipset {set_name}", result)

    def ensure_rules(self) -> None:
        self._create_sets()
        added: list[tuple[str, ...]] = []
        for spec in self._specs():
            binary, match = spec[0], spec[1:]
            check = self._run((binary, "-C", CHAIN, *match))
            if check.ok:
                continue
            if not _rule_absent(check):
                raise self._fail(f"checking {binary} rule", check)
            result = self._run((binary, "-A", CHAIN, *match))
            if not result.ok:
                failures: list[str] = []
                for done in reversed(added):
                    undo = self._run((done[0], "-D", CHAIN, *done[1:]))
                    if not undo.ok:
                        failures.append(f"could not undo {' '.join((done[0], '-D', CHAIN, *done[1:]))}")
                raise self._rolled_back(f"adding {binary} rule", result, failures)
            added.append(spec)

    def remove_owned_rules(self) -> None:
        for spec in self._specs():
            binary, match = spec[0], spec[1:]
            check = self._run((binary, "-C", CHAIN, *match))
            if not check.ok:
                if _rule_absent(check):
                    continue
                raise self._fail(f"checking {binary} rule", check)
            result = self._run((binary, "-D", CHAIN, *match))
            if not result.ok:
                raise self._fail(f"removing {binary} rule", result)

    def destroy_owned_sets(self) -> None:
        for set_name in self._names.all():
            result = self._run(("ipset", "destroy", set_name))
            if not result.ok and _SET_ABSENT_MARK not in (result.stderr or ""):
                raise self._fail(f"destroying ipset {set_name}", result)

    def snapshot(self, sets: Iterable[str]) -> dict[str, frozenset[str]]:
        out: dict[str, frozenset[str]] = {}
        for set_name in sets:
            result = self._run(("ipset", "save", set_name))
            if not result.ok:
                raise self._fail(f"saving ipset {set_name}", result)
            members = set()
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "add" and parts[1] == set_name:
                    members.add(parts[2])
            out[set_name] = frozenset(members)
        return out

    def restore_snapshot(self, snapshot: dict[str, frozenset[str]]) -> None:
        lines: list[str] = []
        for set_name, members in snapshot.items():
            lines.append(f"flush {set_name}")
            lines.extend(f"add {set_name} {ip}" for ip in sorted(members))
        if not lines:
            return
        result = self._run(("ipset", "restore", "-exist"), "\n".join(lines) + "\n")
        if not result.ok:
            raise self._fail("restoring ipset snapshot", result)

    def apply_membership(self, changes: Sequence[MembershipChange]) -> None:
        if not changes:
            return
        touched = sorted({c.set_name for c in changes})
        snap = self.snapshot(touched)
        lines = [
            f"{'add' if c.add else 'del'} {c.set_name} {c.address}" for c in changes
        ]
        result = self._run(("ipset", "restore", "-exist"), "\n".join(lines) + "\n")
        if result.ok:
            return
        try:
            self.restore_snapshot(snap)
        except PolicyApplyError as exc:
            raise PolicyApplyError(f"ipset update failed and rollback failed: {exc}") from exc
        raise self._fail("ipset update (rolled back)", result)


class SequentialFirewallBackend(FirewallBackend):
    """Fallback without ipset: one tracked per-IP REJECT rule per address."""

    def __init__(
        self,
        runner,
        names: FirewallSetNames = FirewallSetNames(),
        which: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        super().__init__(runner, which)
        self._names = names
        self._meta = _set_meta(names)
        self._tracked: list[tuple[str, ...]] = []

    def set_name(self, direction: Direction, family: int) -> str:
        return IpSetFirewallBackend(self._runner, self._names, self._which).set_name(direction, family)

    def ensure_rules(self) -> None:
        return None

    def _rule(self, change: MembershipChange) -> tuple[str, ...]:
        family, match = self._meta[change.set_name]
        flag = "-s" if match == "src" else "-d"
        return (_family_binary(family), CHAIN, flag, change.address, *_REJECT_ANY)

    def list_owned_rules(self) -> tuple[tuple[str, ...], ...]:
        return tuple(self._tracked)

    def apply_membership(self, changes: Sequence[MembershipChange]) -> None:
        done: list[tuple[bool, tuple[str, ...]]] = []  # (was_added, rule)
        for change in changes:
            rule = self._rule(change)
            tracked = rule in self._tracked
            if change.add and not tracked:
                result = self._run((rule[0], "-I", *rule[1:]))
                if not result.ok:
                    failures = self._undo(done)
                    raise self._rolled_back(f"adding {rule[0]} rule", result, failures)
                self._tracked.append(rule)
                done.append((True, rule))
            elif not change.add and tracked:
                result = self._run((rule[0], "-D", *rule[1:]))
                if not result.ok:
                    failures = self._undo(done)
                    raise self._rolled_back(f"removing {rule[0]} rule", result, failures)
                self._tracked.remove(rule)
                done.append((False, rule))

    def _undo(self, done: list[tuple[bool, tuple[str, ...]]]) -> list[str]:
        failures: list[str] = []
        for was_added, rule in reversed(done):
            if was_added:
                inverse = (rule[0], "-D", *rule[1:])
                ok = self._run(inverse).ok
                if ok:
                    self._tracked.remove(rule)
            else:
                inverse = (rule[0], "-I", *rule[1:])
                ok = self._run(inverse).ok
                if ok:
                    self._tracked.append(rule)
            if not ok:
                failures.append(f"could not undo {' '.join(inverse)}")
        return failures

    def remove_owned_rules(self) -> None:
        for rule in list(self._tracked):
            result = self._run((rule[0], "-D", *rule[1:]))
            if not result.ok:
                raise self._fail(f"removing {rule[0]} rule", result)
            self._tracked.remove(rule)

    def destroy_owned_sets(self) -> None:
        return None

    def snapshot(self, sets: Iterable[str]) -> dict[str, frozenset[str]]:
        return {}

    def restore_snapshot(self, snapshot: dict[str, frozenset[str]]) -> None:
        return None


def make_firewall_backend(
    runner,
    which: Callable[[str], Optional[str]] = shutil.which,
) -> FirewallBackend:
    pre = IpSetFirewallBackend(runner, which=which).preflight()
    if "iptables" in pre.missing or "ip6tables" in pre.missing:
        raise PreflightError(f"missing required binaries: {', '.join(pre.missing)}")
    if pre.ipset_ok:
        return IpSetFirewallBackend(runner, which=which)
    return SequentialFirewallBackend(runner, which=which)

"""Ownership-aware tc controller for per-host HTB limits.

Owns root qdisc ``10:`` and reserved default class ``10:30``. Never deletes a
foreign qdisc. Every command is an argv list run through ``CommandRunner``.
"""

from __future__ import annotations

import json
import re
from enum import Enum
from typing import Iterable, Optional, Sequence

from evillimiter.networking.errors import CommandResult, PolicyApplyError
from evillimiter.networking.policy_model import Direction, HostAddress, LimitProfile
from evillimiter.networking.rule_generator import DEFAULT_CLASS_ID, RuleGenerator as RG

ROOT_HANDLE = "10:"
# Legacy tool ran `htb default 30`; the kernel reads that as hex, stores minor
# 0x30, and prints it as "0x30". Compare against the stored value, not decimal 30.
LEGACY_STORED_DEFAULT = 0x30
_ID_MIN, _ID_MAX = 1, 999
_BURST_FLOOR = 1600
_TEXT_QDISC_RE = re.compile(r"^qdisc (\S+) (\S+) root\b(.*)$")
_TEXT_DEFAULT_RE = re.compile(r"\bdefault (0x[0-9a-fA-F]+|\d+)")


class RootState(Enum):
    ABSENT = "absent"
    OWNED = "owned"
    LEGACY = "legacy"
    FOREIGN = "foreign"


def _tc_rate(bps: int) -> str:
    """Exact tc rate text: no rounding, unit chosen only when it divides evenly."""
    for unit, factor in (("gbit", 10**9), ("mbit", 10**6), ("kbit", 10**3)):
        if bps and bps % factor == 0:
            return f"{bps // factor}{unit}"
    return f"{bps}bit"


def _parse_default(value) -> Optional[int]:
    """htb default minor: tc stores and prints it as hex (``0x30``).

    Accepts the JSON string form (``"0x30"``), a JSON int, or hex text from the
    plain-text form. Returns None when the value is absent or unparseable.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16)  # accepts the 0x prefix
        except ValueError:
            return None
    return None


def _family_of(addr: HostAddress) -> int:
    return addr.family


def _mark_chain(direction: Direction) -> tuple[str, str]:
    if direction == Direction.OUTGOING:
        return "POSTROUTING", "-s"
    if direction == Direction.INCOMING:
        return "PREROUTING", "-d"
    raise ValueError("direction must be exactly OUTGOING or INCOMING")


def _inverse(argv: Sequence[str]) -> list[str]:
    """Inverse of an iptables ``-A`` mark command (swap -A for -D)."""
    out = list(argv)
    out[out.index("-A")] = "-D"
    return out


class TcController:
    def __init__(
        self,
        interface: str,
        runner,
        *,
        root_handle: str = ROOT_HANDLE,
        id_pool: Optional[Iterable[int]] = None,
    ) -> None:
        self.interface = interface
        self.runner = runner
        self.root_handle = root_handle
        pool = range(_ID_MIN, _ID_MAX + 1) if id_pool is None else id_pool
        self._pool = [i for i in pool if i != DEFAULT_CLASS_ID]
        self._in_use: set[int] = set()

    # -- pure helpers ---------------------------------------------------

    def burst_bytes(self, rate) -> int:
        """10 ms bucket in bytes, floored at 1600."""
        return max(_BURST_FLOOR, int(rate.rate // 800))

    def netem_params(self, rate) -> tuple[int, int, int]:
        """(delay_ms, jitter_ms, loss_pct) for a rate in bits/sec."""
        bps = rate.rate
        if bps < 50_000:
            return 200, 100, 20
        if bps < 500_000:
            return 150, 80, 10
        if bps < 2_000_000:
            return 100, 50, 5
        return 50, 25, 2

    def allocate_id(self) -> int:
        for candidate in self._pool:
            if candidate not in self._in_use:
                self._in_use.add(candidate)
                return candidate
        raise PolicyApplyError("tc limit id pool exhausted")

    def release_id(self, limit_id: int) -> None:
        self._in_use.discard(limit_id)

    # -- probing --------------------------------------------------------

    def probe_root(self) -> RootState:
        result = self.runner.run(
            ["tc", "-j", "qdisc", "show", "dev", self.interface], root=True
        )
        parsed = self._parse_json_root(result) if result.ok else None
        if parsed is not None:
            return parsed
        text = self.runner.run(["tc", "qdisc", "show", "dev", self.interface], root=True)
        if not text.ok:
            raise PolicyApplyError(
                f"cannot read tc qdisc on {self.interface}: {text.stderr.strip()}"
            )
        return self._parse_text_root(text.stdout)

    def preflight(self) -> RootState:
        return self.probe_root()

    def _classify(self, kind: str, handle: str, default: Optional[int]) -> RootState:
        if kind == "noqueue":
            return RootState.ABSENT
        if kind == "htb" and handle == self.root_handle:
            return RootState.OWNED
        if kind == "htb" and handle == "1:" and default == LEGACY_STORED_DEFAULT:
            return RootState.LEGACY
        return RootState.FOREIGN

    def _parse_json_root(self, result: CommandResult) -> Optional[RootState]:
        """Classify from JSON; None when JSON is unusable or has no root entry."""
        try:
            entries = json.loads(result.stdout or "[]")
        except ValueError:
            return None
        if not isinstance(entries, list):
            return None
        roots = [e for e in entries if isinstance(e, dict) and e.get("root")]
        if not roots:
            return None
        root = roots[0]
        options = root.get("options") or {}
        default = options.get("default") if isinstance(options, dict) else None
        return self._classify(str(root.get("kind", "")), str(root.get("handle", "")),
                              _parse_default(default))

    def _parse_text_root(self, stdout: str) -> RootState:
        for line in stdout.splitlines():
            match = _TEXT_QDISC_RE.match(line.strip())
            if not match:
                continue
            kind, handle, rest = match.group(1), match.group(2), match.group(3)
            default_match = _TEXT_DEFAULT_RE.search(rest)
            default = _parse_default(default_match.group(1)) if default_match else None
            return self._classify(kind, handle, default)
        return RootState.ABSENT

    # -- root lifecycle -------------------------------------------------

    def ensure_root(self) -> None:
        state = self.probe_root()
        if state is RootState.FOREIGN:
            raise PolicyApplyError(
                f"foreign root qdisc on {self.interface}; refusing to modify it"
            )
        if state is RootState.LEGACY:
            raise PolicyApplyError(
                f"legacy tool root 1: on {self.interface}; run evillimiter --flush first"
            )
        created = state is RootState.ABSENT
        if created:
            self._check(RG.tc_root_add(self.interface), "create tc root")
        if not self._default_class_present():
            try:
                self._check(
                    RG.tc_default_class_add(self.interface, DEFAULT_CLASS_ID),
                    "create tc default class",
                )
            except PolicyApplyError:
                if created:
                    self.runner.run(RG.tc_root_del(self.interface), root=True)
                raise

    def _default_class_present(self) -> bool:
        result = self.runner.run(
            ["tc", "-j", "class", "show", "dev", self.interface], root=True
        )
        if not result.ok:
            raise PolicyApplyError(
                f"cannot list tc classes on {self.interface}: {result.stderr.strip()}"
            )
        try:
            classes = json.loads(result.stdout or "[]")
        except ValueError as exc:
            raise PolicyApplyError("unparseable tc class listing") from exc
        target = f"{self.root_handle}{DEFAULT_CLASS_ID}"
        return any(isinstance(c, dict) and c.get("handle") == target for c in classes)

    def cleanup_owned(self) -> None:
        if self.probe_root() is RootState.OWNED:
            self._check(RG.tc_root_del(self.interface), "delete owned tc root")

    def remove_legacy_root(self) -> bool:
        if self.probe_root() is not RootState.LEGACY:
            return False
        self._check(RG.tc_root_del(self.interface), "delete legacy tc root")
        return True

    # -- per-limit shaping ---------------------------------------------

    def add_shape(
        self,
        limit_id: int,
        addresses: Sequence[HostAddress],
        direction: Direction,
        rate,
        profile: LimitProfile,
    ) -> None:
        self._validate_id(limit_id)
        chain, flag = _mark_chain(direction)
        rate_text = _tc_rate(rate.rate)
        burst = self.burst_bytes(rate)
        families = sorted({_family_of(a) for a in addresses})

        steps: list[tuple[list[str], list[str]]] = []  # (apply, inverse)
        for addr in addresses:
            mark = RG.iptables_mark(
                "-A", "mangle", chain, addr.address, limit_id, flag, family=addr.family
            )
            steps.append((mark, _inverse(mark)))
        class_add = RG.tc_class_add(self.interface, limit_id, rate_text, burst)
        steps.append((class_add, RG.tc_class_del(self.interface, limit_id)))
        for family in families:
            steps.append((
                RG.tc_filter_add(self.interface, limit_id, family),
                RG.tc_filter_del(self.interface, limit_id, family),
            ))
        if profile is LimitProfile.STEALTH:
            delay, jitter, loss = self.netem_params(rate)
            steps.append((
                RG.tc_netem_add(self.interface, limit_id, delay, jitter, loss),
                RG.tc_qdisc_del(self.interface, f"{1000 + limit_id}:"),
            ))

        applied: list[list[str]] = []
        for apply_argv, inverse_argv in steps:
            result = self.runner.run(apply_argv, root=True)
            if not result.ok:
                for undo in reversed(applied):
                    self.runner.run(undo, root=True)
                raise PolicyApplyError(
                    f"tc/iptables step failed for limit {limit_id}: "
                    f"{result.stderr.strip() or result.returncode}"
                )
            applied.append(inverse_argv)

    def remove_shape(
        self,
        limit_id: int,
        addresses: Sequence[HostAddress],
        direction: Direction,
        profile: LimitProfile,
    ) -> None:
        self._validate_id(limit_id)
        chain, flag = _mark_chain(direction)
        families = sorted({_family_of(a) for a in addresses})
        argvs: list[list[str]] = [
            RG.tc_filter_del(self.interface, limit_id, family) for family in families
        ]
        if profile is LimitProfile.STEALTH:
            argvs.append(RG.tc_qdisc_del(self.interface, f"{1000 + limit_id}:"))
        argvs.append(RG.tc_class_del(self.interface, limit_id))
        for addr in addresses:
            argvs.append(RG.iptables_mark(
                "-D", "mangle", chain, addr.address, limit_id, flag, family=addr.family
            ))
        for argv in argvs:
            result = self.runner.run(argv, root=True)
            if not result.ok:
                raise PolicyApplyError(
                    f"remove limit {limit_id} failed, state unknown: "
                    f"{result.stderr.strip() or result.returncode}"
                )
        self.release_id(limit_id)

    # -- internals ------------------------------------------------------

    def _validate_id(self, limit_id: int) -> None:
        if (
            isinstance(limit_id, bool)
            or not isinstance(limit_id, int)
            or not _ID_MIN <= limit_id <= _ID_MAX
            or limit_id == DEFAULT_CLASS_ID
        ):
            raise ValueError(f"limit id {limit_id!r} outside pool (1..999 excluding 30)")

    def _check(self, argv: Sequence[str], what: str) -> None:
        result = self.runner.run(argv, root=True)
        if not result.ok:
            raise PolicyApplyError(f"{what} failed: {result.stderr.strip() or result.returncode}")

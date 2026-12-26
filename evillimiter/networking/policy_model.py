"""Pure policy primitives and input parsers.

This module intentionally has no side effects and does not touch the kernel,
network, or filesystem.  It is safe to import from tests and worker threads.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum, IntFlag
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:  # pragma: no cover - typing only
    from evillimiter.networking.utils import BitRate


class Direction(IntFlag):
    """Traffic direction flags."""

    NONE = 0
    OUTGOING = 1
    INCOMING = 2
    BOTH = OUTGOING | INCOMING

    def pretty_direction(self) -> str:
        if self == Direction.OUTGOING:
            return "upload"
        if self == Direction.INCOMING:
            return "download"
        if self == Direction.BOTH:
            return "upload / download"
        return "-"


class PolicyKind(Enum):
    NONE = "none"
    BLOCK = "block"
    LIMIT = "limit"


class LimitProfile(Enum):
    SHAPE = "shape"
    STEALTH = "stealth"


@dataclass(frozen=True)
class HostAddress:
    family: int
    address: str

    def __post_init__(self) -> None:
        if (
            isinstance(self.family, bool)
            or not isinstance(self.family, int)
            or self.family not in (4, 6)
        ):
            raise ValueError("address family must be 4 or 6")
        if not isinstance(self.address, str):
            raise ValueError("address must be canonical IP text")
        try:
            parsed = ipaddress.ip_address(self.address)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {self.address!r}") from exc
        if getattr(parsed, "scope_id", None) is not None:
            raise ValueError("IP address must not include a scope id")
        if parsed.version != self.family:
            raise ValueError(
                f"address {self.address!r} is IPv{parsed.version}, not IPv{self.family}"
            )
        if str(parsed) != self.address:
            raise ValueError(f"address is not canonical IP text: {self.address!r}")


@dataclass(frozen=True)
class ScheduleWindow:
    days: frozenset[int]
    start_minute: int
    end_minute: int

    def __post_init__(self) -> None:
        try:
            days = frozenset(self.days)
        except TypeError as exc:
            raise ValueError("days must be a non-empty set of weekdays") from exc
        if not days or any(
            isinstance(day, bool) or not isinstance(day, int) or not 0 <= day <= 6
            for day in days
        ):
            raise ValueError("days must be a non-empty subset of 0..6 (Mon..Sun)")
        if isinstance(self.start_minute, bool) or not isinstance(self.start_minute, int):
            raise ValueError("start_minute must be an integer")
        if isinstance(self.end_minute, bool) or not isinstance(self.end_minute, int):
            raise ValueError("end_minute must be an integer")
        if not 0 <= self.start_minute < self.end_minute <= 1440:
            raise ValueError("end_minute must be greater than start_minute")
        object.__setattr__(self, "days", days)

    def active_at(self, now: float) -> bool:
        local = time.localtime(now)
        if local.tm_wday not in self.days:
            return False
        minute = local.tm_hour * 60 + local.tm_min
        return self.start_minute <= minute < self.end_minute


def _bit_rate_class() -> type["BitRate"]:
    from evillimiter.networking.utils import BitRate

    return BitRate


@dataclass(frozen=True)
class PolicySpec:
    kind: PolicyKind
    rate: Optional["BitRate"] = None
    profile: LimitProfile = LimitProfile.SHAPE
    expires_at: Optional[float] = None
    quota_bytes: Optional[int] = None
    schedule: Optional[ScheduleWindow] = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, PolicyKind):
            raise ValueError("kind must be a PolicyKind")
        if not isinstance(self.profile, LimitProfile):
            raise ValueError("profile must be a LimitProfile")

        if self.kind is PolicyKind.LIMIT:
            bit_rate_class = _bit_rate_class()
            if not isinstance(self.rate, bit_rate_class):
                raise ValueError("LIMIT policy requires a BitRate")
            if self.rate.rate <= 0:
                raise ValueError("LIMIT policy requires a positive rate")
        elif self.rate is not None:
            raise ValueError(f"{self.kind.name} policy must not specify a rate")

        if self.quota_bytes is not None:
            if self.kind is not PolicyKind.LIMIT:
                raise ValueError("quota is only valid for LIMIT policies")
            if isinstance(self.quota_bytes, bool) or not isinstance(self.quota_bytes, int):
                raise ValueError("quota_bytes must be an integer")
            if self.quota_bytes <= 0:
                raise ValueError("quota_bytes must be positive")

    @classmethod
    def none(cls) -> "PolicySpec":
        return cls(PolicyKind.NONE)


_DURATION_RE = re.compile(r"^([1-9][0-9]*)([smhd])$")
_DURATION_MULTIPLIERS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

_QUOTA_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(B|KB|MB|GB)$", re.IGNORECASE)
_QUOTA_MULTIPLIERS = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3}

_WEEKDAYS = {
    "mon": 0,
    "tue": 1,
    "wed": 2,
    "thu": 3,
    "fri": 4,
    "sat": 5,
    "sun": 6,
}
_CLOCK_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")


def parse_duration(text: str, *, now: float) -> float:
    if not isinstance(text, str):
        raise ValueError("duration must be text")
    match = _DURATION_RE.fullmatch(text)
    if match is None:
        raise ValueError(f"invalid duration: {text!r}")
    amount = int(match.group(1))
    return float(now) + amount * _DURATION_MULTIPLIERS[match.group(2)]


def parse_quota(text: str) -> int:
    if not isinstance(text, str):
        raise ValueError("quota must be text")
    match = _QUOTA_RE.fullmatch(text)
    if match is None:
        raise ValueError(f"invalid quota: {text!r}")
    try:
        amount = Decimal(match.group(1))
    except InvalidOperation as exc:  # pragma: no cover - regex guards this
        raise ValueError(f"invalid quota: {text!r}") from exc
    multiplier = _QUOTA_MULTIPLIERS[match.group(2).upper()]
    total = amount * multiplier
    if total <= 0:
        raise ValueError("quota must be greater than zero")
    if total != total.to_integral_value():
        raise ValueError("quota must be a whole number of bytes")
    return int(total)


def _parse_weekdays(text: str) -> frozenset[int]:
    days: set[int] = set()
    for token in text.split(","):
        if not token:
            raise ValueError(f"invalid weekday list: {text!r}")
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2 or not bounds[0] or not bounds[1]:
                raise ValueError(f"invalid weekday range: {token!r}")
            start = _weekday(bounds[0])
            end = _weekday(bounds[1])
            if start > end:
                raise ValueError(f"weekday range wraps: {token!r}")
            days.update(range(start, end + 1))
        else:
            days.add(_weekday(token))
    return frozenset(days)


def _weekday(text: str) -> int:
    try:
        return _WEEKDAYS[text]
    except KeyError as exc:
        raise ValueError(f"invalid weekday: {text!r}") from exc


def _parse_clock(text: str) -> int:
    match = _CLOCK_RE.fullmatch(text)
    if match is None:
        raise ValueError(f"invalid time: {text!r}")
    hour = int(match.group(1))
    minute = int(match.group(2))
    return hour * 60 + minute


def parse_schedule(text: str) -> ScheduleWindow:
    if not isinstance(text, str):
        raise ValueError("schedule must be text")
    parts = text.strip().lower().rsplit(None, 1)
    if len(parts) != 2:
        raise ValueError("schedule must be '<days> <HH:MM>-<HH:MM>'")
    days_text, time_text = parts
    days_text = "".join(days_text.split())
    days = _parse_weekdays(days_text)
    time_bounds = time_text.split("-")
    if len(time_bounds) != 2:
        raise ValueError("schedule must be '<days> <HH:MM>-<HH:MM>'")
    start = _parse_clock(time_bounds[0])
    end = _parse_clock(time_bounds[1])
    if end <= start:
        raise ValueError("schedule end time must be greater than start time")
    return ScheduleWindow(days=days, start_minute=start, end_minute=end)

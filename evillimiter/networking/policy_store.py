"""Persistent policy state and append-only audit log.

Files live under a private state directory (mode 0700).  Every file is written
with mode 0600 through an atomic tmp + fsync + os.replace sequence.  No secret
material is ever stored here: bindings carry only the MAC, an optional
canonical DHCP fingerprint hash used as a same-MAC guard, and policy values.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Optional

from evillimiter.networking.policy_model import (
    Direction,
    LimitProfile,
    PolicyKind,
    PolicySpec,
    ScheduleWindow,
)
from evillimiter.networking.errors import PolicyApplyError
from evillimiter.networking.utils import BitRate

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
POLICY_FILE = "policy.json"
AUDIT_FILE = "audit.jsonl"

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_WHITELIST_KINDS = ("mac", "ip", "fingerprint")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _canonical_hash(value: Any) -> None:
    if not isinstance(value, str) or _HASH_RE.fullmatch(value) is None:
        raise ValueError("dhcp_hash must be 64 lowercase hex characters")


@dataclass(frozen=True)
class WhitelistEntry:
    kind: Literal["mac", "ip", "fingerprint"]
    value: str

    def __post_init__(self) -> None:
        if self.kind not in _WHITELIST_KINDS:
            raise ValueError(f"whitelist kind must be one of {_WHITELIST_KINDS}")
        if not isinstance(self.value, str) or not self.value:
            raise ValueError("whitelist value must be non-empty text")
        if self.kind == "fingerprint":
            _canonical_hash(self.value)
        elif self.kind == "mac":
            if _MAC_RE.fullmatch(self.value) is None:
                raise ValueError(f"whitelist MAC must be lowercase aa:bb:cc:dd:ee:ff: {self.value!r}")
        elif self.kind == "ip":
            try:
                ipaddress.ip_address(self.value)
            except ValueError as exc:
                raise ValueError(f"invalid whitelist IP: {self.value!r}") from exc


@dataclass(frozen=True)
class StoredBinding:
    mac: str
    dhcp_hash: Optional[str]
    direction: Direction
    spec: PolicySpec
    created_at: float
    updated_at: float

    def __post_init__(self) -> None:
        if not isinstance(self.mac, str) or not self.mac:
            raise ValueError("mac must be non-empty text")
        if self.dhcp_hash is not None:
            _canonical_hash(self.dhcp_hash)
        if not isinstance(self.direction, Direction):
            raise ValueError("direction must be a Direction")
        if not isinstance(self.spec, PolicySpec):
            raise ValueError("spec must be a PolicySpec")
        for name in ("created_at", "updated_at"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number")


@dataclass(frozen=True)
class PolicyStoreData:
    bindings: tuple[StoredBinding, ...] = ()
    groups: dict[str, frozenset[str]] = field(default_factory=dict)
    whitelist: tuple[WhitelistEntry, ...] = ()


def default_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME")
    if base:
        return Path(base) / "evillimiter"
    return Path.home() / ".local" / "state" / "evillimiter"


# --- serialization -------------------------------------------------------

def _spec_to_dict(spec: PolicySpec) -> dict[str, Any]:
    schedule = None
    if spec.schedule is not None:
        schedule = {
            "days": sorted(spec.schedule.days),
            "start_minute": spec.schedule.start_minute,
            "end_minute": spec.schedule.end_minute,
        }
    return {
        "kind": spec.kind.value,
        "rate": spec.rate.rate if spec.rate is not None else None,
        "profile": spec.profile.value,
        "expires_at": spec.expires_at,
        "quota_bytes": spec.quota_bytes,
        "schedule": schedule,
    }


def _spec_from_dict(raw: dict) -> PolicySpec:
    rate = raw["rate"]
    if rate is not None:
        if isinstance(rate, bool) or not isinstance(rate, int):
            raise ValueError("rate must be an integer number of bits per second")
        rate = BitRate(rate)
    schedule = None
    if raw["schedule"] is not None:
        sched = raw["schedule"]
        schedule = ScheduleWindow(
            frozenset(sched["days"]), sched["start_minute"], sched["end_minute"]
        )
    expires_at = raw["expires_at"]
    if expires_at is not None and (
        isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
    ):
        raise ValueError("expires_at must be a number or null")
    return PolicySpec(
        kind=PolicyKind(raw["kind"]),
        rate=rate,
        profile=LimitProfile(raw["profile"]),
        expires_at=expires_at,
        quota_bytes=raw["quota_bytes"],
        schedule=schedule,
    )


def _binding_to_dict(binding: StoredBinding) -> dict[str, Any]:
    return {
        "mac": binding.mac,
        "dhcp_hash": binding.dhcp_hash,
        "direction": int(binding.direction),
        "spec": _spec_to_dict(binding.spec),
        "created_at": binding.created_at,
        "updated_at": binding.updated_at,
    }


def _binding_from_dict(raw: dict) -> StoredBinding:
    return StoredBinding(
        mac=raw["mac"],
        dhcp_hash=raw["dhcp_hash"],
        direction=Direction(raw["direction"]),
        spec=_spec_from_dict(raw["spec"]),
        created_at=raw["created_at"],
        updated_at=raw["updated_at"],
    )


def _data_to_dict(data: PolicyStoreData) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "bindings": [_binding_to_dict(b) for b in data.bindings],
        "groups": {name: sorted(members) for name, members in sorted(data.groups.items())},
        "whitelist": [{"kind": e.kind, "value": e.value} for e in data.whitelist],
    }


def _data_from_dict(raw: Any) -> PolicyStoreData:
    if not isinstance(raw, dict):
        raise ValueError("policy file must be a JSON object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise PolicyApplyError(
            f"unsupported policy schema_version: {raw.get('schema_version')!r}"
        )
    for key in ("bindings", "whitelist"):
        if not isinstance(raw[key], list):
            raise ValueError(f"{key} must be a list")
    if not isinstance(raw["groups"], dict):
        raise ValueError("groups must be an object")
    groups: dict[str, frozenset[str]] = {}
    for name, members in raw["groups"].items():
        if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
            raise ValueError(f"group {name!r} must be a list of strings")
        groups[name] = frozenset(members)
    bindings = tuple(_binding_from_dict(b) for b in raw["bindings"])
    whitelist = tuple(WhitelistEntry(e["kind"], e["value"]) for e in raw["whitelist"])
    return PolicyStoreData(bindings=bindings, groups=groups, whitelist=whitelist)


# --- filesystem helpers --------------------------------------------------

def _ensure_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class PolicyStore:
    def __init__(self, state_dir: Optional[Path] = None) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else default_state_dir()

    @property
    def policy_path(self) -> Path:
        return self.state_dir / POLICY_FILE

    @property
    def audit_path(self) -> Path:
        return self.state_dir / AUDIT_FILE

    def load(self) -> PolicyStoreData:
        path = self.policy_path
        try:
            raw_bytes = path.read_bytes()
        except FileNotFoundError:
            return PolicyStoreData()
        try:
            return _data_from_dict(json.loads(raw_bytes.decode("utf-8")))
        except PolicyApplyError:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
            self._quarantine(path, exc)
            return PolicyStoreData()

    def _quarantine(self, path: Path, reason: Exception) -> None:
        target = path.with_name(f"{path.name}.corrupt-{time.time_ns()}")
        try:
            os.replace(path, target)
        except OSError as exc:
            logger.warning(
                "policy store %s unreadable (%s); quarantine failed: %s", path, reason, exc
            )
            return
        logger.warning(
            "policy store %s unreadable (%s); moved to %s", path, reason, target
        )

    def save(self, data: PolicyStoreData) -> None:
        _ensure_dir(self.state_dir)
        payload = json.dumps(_data_to_dict(data), indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=self.state_dir, prefix=".policy.", suffix=".tmp"
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.policy_path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise
        _fsync_dir(self.state_dir)

    def append_audit(self, event: dict) -> None:
        if not isinstance(event, dict):
            raise ValueError("audit event must be a dict")
        _ensure_dir(self.state_dir)
        record = dict(event)
        record.setdefault("ts", time.time())
        line = json.dumps(record, sort_keys=True) + "\n"
        fd = os.open(
            self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
        )
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def read_audit(self, limit: int) -> list[dict]:
        if limit <= 0:
            return []
        try:
            raw_bytes = self.audit_path.read_bytes()
        except FileNotFoundError:
            return []
        # ponytail: whole file read; add tail-seek when the audit log grows large.
        recent: deque[dict] = deque(maxlen=limit)
        for line in raw_bytes.splitlines():
            try:
                entry = json.loads(line.decode("utf-8"))
            except ValueError:
                continue
            if isinstance(entry, dict):
                recent.append(entry)
        return list(recent)

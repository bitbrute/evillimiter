"""Runtime ownership marker.

Persists a small JSON file so a later invocation (or ``--flush``) can tell
which kernel state was created by a previous run and what the original
forwarding values were.  The file lives in ``/run/evillimiter/`` (0700) and
is written atomically (tmp + fsync + rename) with 0600 permissions.
"""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, fields
from typing import Callable, Optional
from pathlib import Path

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1


@dataclass
class RuntimeOwnership:
    """Snapshot of kernel state owned by one evillimiter process."""

    schema_version: int
    pid: int
    interface: str
    original_ipv4_forward: int
    original_ipv6_iface_forward: Optional[int]  # None = unknown; restore skips v6
    owned_tc_handle: Optional[str] = None


class RuntimeStateStore:
    """Atomic JSON marker in ``/run/evillimiter/state.json``.

    Parameters
    ----------
    path:
        Override the default path (use a ``tmp_path`` fixture in tests).
    is_pid_alive:
        Injectable predicate so tests don't need real /proc.  Default uses
        ``os.kill(pid, 0)``.
    """

    def __init__(
        self,
        path: Optional[Path] = None,
        is_pid_alive: Optional[Callable[[int], bool]] = None,
    ) -> None:
        self.path = Path(path) if path is not None else Path("/run/evillimiter/state.json")
        self._is_pid_alive = is_pid_alive or _default_is_pid_alive

    # -- public API -------------------------------------------------------

    def load(self) -> Optional[RuntimeOwnership]:
        """Return the stored marker, or ``None`` when absent / corrupt.

        Corrupt or unsupported-schema files are renamed to
        ``state.json.corrupt-<ts>`` and ``load()`` returns ``None`` with a
        warning.
        """
        if not self.path.exists():
            return None
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("top-level value is not an object")
            if data.get("schema_version") != SCHEMA_VERSION:
                raise ValueError(
                    f"unsupported schema_version {data.get('schema_version')!r}"
                )
            # Validate required fields exist and have the right types.
            for f in fields(RuntimeOwnership):
                if f.name not in data:
                    raise ValueError(f"missing field {f.name!r}")
                value = data[f.name]
                if f.name == "owned_tc_handle":
                    if value is not None and not isinstance(value, str):
                        raise ValueError("owned_tc_handle must be str or None")
                elif f.name == "original_ipv6_iface_forward":
                    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                        raise ValueError(f"{f.name} must be int or None")
                elif f.name in ("schema_version", "pid", "original_ipv4_forward"):
                    if not isinstance(value, int) or isinstance(value, bool):
                        raise ValueError(f"{f.name} must be int")
                else:
                    if not isinstance(value, str):
                        raise ValueError(f"{f.name} must be str")
            return RuntimeOwnership(
                schema_version=data["schema_version"],
                pid=data["pid"],
                interface=data["interface"],
                original_ipv4_forward=data["original_ipv4_forward"],
                original_ipv6_iface_forward=data["original_ipv6_iface_forward"],
                owned_tc_handle=data["owned_tc_handle"],
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            log.warning(
                "runtime marker corrupt (%s); moving aside", exc,
            )
            self._rename_corrupt()
            return None

    def save(self, marker: RuntimeOwnership) -> None:
        """Atomically write *marker* (tmp + fsync + replace, 0600)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        payload = json.dumps(asdict(marker), sort_keys=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)

    def clear(self) -> None:
        """Remove the marker file.  Idempotent (no error when absent)."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass

    def is_pid_alive(self, pid: int) -> bool:
        """Return True when *pid* is a live process on this host."""
        return self._is_pid_alive(pid)

    # -- internals --------------------------------------------------------

    def _rename_corrupt(self) -> None:
        ts = int(time.time())
        target = self.path.with_name(f"{self.path.name}.corrupt-{ts}")
        try:
            self.path.replace(target)
        except OSError:
            pass


def _default_is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

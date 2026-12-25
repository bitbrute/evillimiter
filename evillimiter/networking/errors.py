from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandError(RuntimeError):
    def __init__(self, result: CommandResult, message: Optional[str] = None) -> None:
        self.result = result
        if message is None:
            message = f"command failed with exit code {result.returncode}"
            detail = result.stderr.strip() or result.stdout.strip()
            if detail:
                message = f"{message}: {detail}"
        super().__init__(message)


class PolicyApplyError(RuntimeError):
    pass


class ScanError(RuntimeError):
    pass


class SpooferError(RuntimeError):
    pass


class PreflightError(RuntimeError):
    pass

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from .errors import CommandError, CommandResult


@dataclass(frozen=True)
class RecordedCall:
    argv: tuple[str, ...]
    root: bool
    input_text: Optional[str]


class CommandRunner:
    def __init__(
        self,
        dry_run: bool = False,
        euid_getter: Callable[[], int] = os.geteuid,
    ) -> None:
        self.dry_run = dry_run
        self._euid_getter = euid_getter
        self.calls: list[RecordedCall] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        root: bool = True,
        input_text: Optional[str] = None,
        timeout: float = 10.0,
        check: bool = False,
    ) -> CommandResult:
        call = RecordedCall(
            argv=tuple(argv),
            root=root,
            input_text=input_text,
        )
        if self.dry_run:
            self.calls.append(call)
            result = CommandResult(0, "", "")
        else:
            command = list(call.argv)
            if root and self._euid_getter() != 0:
                command = ["sudo", "-n", *command]
            result = self._execute(command, input_text=input_text, timeout=timeout)
        if check and not result.ok:
            raise CommandError(result)
        return result

    @staticmethod
    def _execute(
        command: list[str],
        *,
        input_text: Optional[str],
        timeout: float,
    ) -> CommandResult:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            return CommandResult(124, stdout or "", stderr or "")
        return CommandResult(process.returncode, stdout or "", stderr or "")

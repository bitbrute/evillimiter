from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from .errors import CommandError, CommandResult

_KILL_REAP_TIMEOUT = 1.0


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

    @classmethod
    def _execute(
        cls,
        command: list[str],
        *,
        input_text: Optional[str],
        timeout: float,
    ) -> CommandResult:
        try:
            process = subprocess.Popen(
                command,
                stdin=(
                    subprocess.PIPE
                    if input_text is not None
                    else subprocess.DEVNULL
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except OSError as exc:
            returncode = 127 if isinstance(exc, FileNotFoundError) else 126
            return CommandResult(returncode, "", str(exc))

        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            partial_stdout = cls._coerce_text(exc.stdout)
            partial_stderr = cls._coerce_text(exc.stderr)
            cls._kill_process_group(process)
            try:
                tail_stdout, tail_stderr = process.communicate(
                    timeout=_KILL_REAP_TIMEOUT
                )
            except subprocess.TimeoutExpired as second_exc:
                stdout = cls._merge_text(
                    partial_stdout, cls._coerce_text(second_exc.stdout)
                )
                stderr = cls._merge_text(
                    partial_stderr, cls._coerce_text(second_exc.stderr)
                )
                cls._close_streams(process)
                try:
                    process.wait(timeout=_KILL_REAP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    pass
                return CommandResult(124, stdout, stderr)
            stdout = cls._merge_text(
                partial_stdout, cls._coerce_text(tail_stdout)
            )
            stderr = cls._merge_text(
                partial_stderr, cls._coerce_text(tail_stderr)
            )
            return CommandResult(124, stdout, stderr)
        return CommandResult(
            process.returncode,
            cls._coerce_text(stdout),
            cls._coerce_text(stderr),
        )

    @staticmethod
    def _kill_process_group(process: subprocess.Popen) -> None:
        # start_new_session makes the child a session and process-group leader,
        # so killing the group also terminates children such as sudo's command.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                process.kill()
            except ProcessLookupError:
                pass

    @staticmethod
    def _close_streams(process: subprocess.Popen) -> None:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    @staticmethod
    def _coerce_text(value: object) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    @staticmethod
    def _merge_text(partial: str, tail: str) -> str:
        if not partial:
            return tail
        if not tail:
            return partial
        if tail.startswith(partial):
            return tail
        if partial.startswith(tail):
            return partial
        return partial + tail

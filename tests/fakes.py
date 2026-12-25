from __future__ import annotations

from collections import deque
from typing import Callable, Optional, Sequence

from evillimiter.networking.command_runner import RecordedCall
from evillimiter.networking.errors import CommandError, CommandResult


class FakeCommandRunner:
    def __init__(self) -> None:
        self.calls: list[RecordedCall] = []
        self._queued_results: deque[CommandResult] = deque()
        self._failures: list[
            tuple[Callable[[RecordedCall], bool], CommandResult]
        ] = []

    def queue(self, *results: CommandResult) -> None:
        self._queued_results.extend(results)

    def fail_on(
        self,
        predicate: Callable[[RecordedCall], bool],
        result: CommandResult,
    ) -> None:
        self._failures.append((predicate, result))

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
        self.calls.append(call)

        result = None
        for predicate, failure in self._failures:
            if predicate(call):
                result = failure
                break
        if result is None:
            if self._queued_results:
                result = self._queued_results.popleft()
            else:
                result = CommandResult(0, "", "")

        if check and not result.ok:
            raise CommandError(result)
        return result


__all__ = ["FakeCommandRunner", "RecordedCall"]

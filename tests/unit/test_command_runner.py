import os
import sys
import time
from pathlib import Path

import pytest

import evillimiter.networking.command_runner as command_runner
from evillimiter.networking.command_runner import CommandRunner
from evillimiter.networking.errors import CommandError, CommandResult
from tests.fakes import FakeCommandRunner, RecordedCall


class _FakeProcess:
    def __init__(self, stdout="", stderr="", returncode=0):
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode
        self.received_input = None
        self.received_timeout = None
        self.killed = False

    def communicate(self, input=None, timeout=None):
        self.received_input = input
        self.received_timeout = timeout
        return self._stdout, self._stderr

    def kill(self):
        self.killed = True


def test_argv_never_uses_shell(monkeypatch):
    spawned = {}
    process = _FakeProcess(stdout="a b\n")

    def fake_popen(argv, **kwargs):
        spawned["argv"] = argv
        spawned["kwargs"] = kwargs
        return process

    monkeypatch.setattr(command_runner.subprocess, "Popen", fake_popen)
    runner = CommandRunner(euid_getter=lambda: 0)

    result = runner.run(["echo", "a b"], root=False)

    assert result == CommandResult(0, "a b\n", "")
    assert isinstance(spawned["argv"], list)
    assert spawned["argv"] == ["echo", "a b"]
    assert spawned["kwargs"].get("shell", False) is False
    assert all(isinstance(part, str) for part in spawned["argv"])


def test_root_prefix_only_when_not_root(monkeypatch):
    spawned = []

    def fake_popen(argv, **kwargs):
        spawned.append(argv)
        return _FakeProcess()

    monkeypatch.setattr(command_runner.subprocess, "Popen", fake_popen)

    non_root = CommandRunner(euid_getter=lambda: 1000)
    non_root.run(["echo", "hi"])
    assert spawned[-1] == ["sudo", "-n", "echo", "hi"]

    root = CommandRunner(euid_getter=lambda: 0)
    root.run(["echo", "hi"])
    assert spawned[-1] == ["echo", "hi"]

    non_root.run(["echo", "hi"], root=False)
    assert spawned[-1] == ["echo", "hi"]


def test_input_text_passed_to_stdin():
    runner = CommandRunner(euid_getter=lambda: 0)
    payload = "add s 1.2.3.4 -exist\n"
    script = "import sys; sys.stdout.write(sys.stdin.read())"

    result = runner.run(
        [sys.executable, "-c", script],
        root=False,
        input_text=payload,
    )

    assert result.ok
    assert payload in result.stdout


def test_timeout_returns_124():
    runner = CommandRunner(euid_getter=lambda: 0)

    result = runner.run(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        root=False,
        timeout=0.05,
    )

    assert result.returncode == 124
    assert not result.ok


def _exited_or_zombie(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return True
    state = stat.rsplit(")", 1)[1].split()[0]
    return state == "Z"


def test_timeout_kills_process_group_and_returns_promptly(tmp_path):
    pid_file = tmp_path / "child.pid"
    parent_script = (
        "import subprocess, sys, time\n"
        f"child = subprocess.Popen([{sys.executable!r}, '-c', "
        "'import time; time.sleep(30)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
        "print('ready', flush=True)\n"
        "time.sleep(30)\n"
    )
    runner = CommandRunner(euid_getter=lambda: 0)

    started = time.monotonic()
    result = runner.run(
        [sys.executable, "-u", "-c", parent_script],
        root=False,
        timeout=0.5,
    )
    elapsed = time.monotonic() - started

    assert result.returncode == 124
    assert not result.ok
    assert "ready" in result.stdout
    assert elapsed < 3.0

    child_pid = int(pid_file.read_text())
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if _exited_or_zombie(child_pid):
            break
        time.sleep(0.02)
    else:
        pytest.fail(f"child process {child_pid} survived timeout")


def test_spawn_missing_binary_returns_127(tmp_path):
    runner = CommandRunner(euid_getter=lambda: 0)
    missing = str(tmp_path / "does-not-exist")

    result = runner.run([missing], root=False)

    assert result.returncode == 127
    assert not result.ok
    assert missing in result.stderr

    with pytest.raises(CommandError) as exc_info:
        runner.run([missing], root=False, check=True)
    assert exc_info.value.result.returncode == 127


def test_spawn_permission_error_returns_126(tmp_path):
    non_executable = tmp_path / "not-executable"
    non_executable.write_text("#!/bin/sh\n")
    non_executable.chmod(0o644)
    runner = CommandRunner(euid_getter=lambda: 0)

    result = runner.run([str(non_executable)], root=False)

    assert result.returncode == 126
    assert not result.ok
    assert str(non_executable) in result.stderr


def test_check_raises_command_error_with_result():
    runner = CommandRunner(euid_getter=lambda: 0)

    with pytest.raises(CommandError) as exc_info:
        runner.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('boom\\n'); sys.exit(3)",
            ],
            root=False,
            check=True,
        )

    result = exc_info.value.result
    assert result.returncode == 3
    assert not result.ok
    assert "boom" in result.stderr


def test_dry_run_records_without_spawn(monkeypatch):
    def fail_popen(*args, **kwargs):
        raise AssertionError("dry_run must not spawn a process")

    monkeypatch.setattr(command_runner.subprocess, "Popen", fail_popen)
    runner = CommandRunner(dry_run=True, euid_getter=lambda: 1000)

    result = runner.run(["echo", "hi"], input_text="payload\n")

    assert result == CommandResult(0, "", "")
    assert result.ok
    assert runner.calls == [
        RecordedCall(argv=("echo", "hi"), root=True, input_text="payload\n")
    ]


def test_fake_runner_records_queues_and_fails_on():
    runner = FakeCommandRunner()
    queued = CommandResult(0, "queued", "")
    failure = CommandResult(2, "", "failed")
    runner.queue(queued)
    runner.fail_on(lambda call: call.argv[0] == "fail", failure)

    assert runner.run(["ok"], root=False) is queued
    assert runner.run(["fail"], root=True) is failure
    with pytest.raises(CommandError) as exc_info:
        runner.run(["fail"], check=True)
    assert exc_info.value.result is failure
    assert runner.run(["default"]).ok

    assert [call.argv for call in runner.calls] == [
        ("ok",),
        ("fail",),
        ("fail",),
        ("default",),
    ]
    assert runner.calls[1] == RecordedCall(("fail",), True, None)

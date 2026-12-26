"""
Optimized Shell Execution Module - argv-based, no shell=True.

All execution goes through direct subprocess argv lists.
Batch execution uses sequential calls (no shell chaining).
"""
import os
import subprocess
import shlex
from functools import lru_cache
from typing import List, Tuple, Optional

from evillimiter.console.io import IO

DEVNULL = subprocess.DEVNULL


@lru_cache(maxsize=32)
def locate_bin(name: str) -> Optional[str]:
    """Locate binary via shutil.which (no shell)."""
    import shutil
    path = shutil.which(name)
    if path is None:
        IO.error("missing util: {}, check your PATH".format(name))
    return path


def _prepare_argv(argv: List[str], root: bool) -> List[str]:
    if root and os.geteuid() != 0:
        return ["sudo"] + list(argv)
    return list(argv)


def execute(argv: List[str], root: bool = True) -> int:
    """Execute an argv list with optional sudo prefix."""
    return subprocess.call(_prepare_argv(argv, root), stdout=DEVNULL, stderr=DEVNULL)


def execute_suppressed(argv: List[str], root: bool = True) -> int:
    """Execute an argv list with suppressed output."""
    return execute(argv, root=root)


def output(argv: List[str], root: bool = True) -> str:
    """Get command output as string from an argv list."""
    return subprocess.check_output(_prepare_argv(argv, root)).decode("utf-8")


def output_suppressed(argv: List[str], root: bool = True) -> str:
    """Get command output with suppressed stderr from an argv list."""
    return subprocess.check_output(_prepare_argv(argv, root), stderr=DEVNULL).decode("utf-8")


def execute_batch(commands: List[List[str]], root: bool = True) -> int:
    """Execute multiple argv lists sequentially. Returns last exit code."""
    if not commands:
        return 0
    rc = 0
    for cmd in commands:
        rc = execute_suppressed(cmd, root=root)
    return rc


def execute_batch_strict(commands: List[List[str]], root: bool = True) -> int:
    """Execute multiple argv lists sequentially, stop on first failure."""
    if not commands:
        return 0
    for cmd in commands:
        rc = execute_suppressed(cmd, root=root)
        if rc != 0:
            return rc
    return 0


class CommandBatcher:
    """Batches argv lists for sequential execution without shell=True."""

    def __init__(self, root: bool = True):
        self.root = root
        self.commands: List[List[str]] = []
        self._executed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._executed and self.commands:
            self.execute()
        return False

    def add(self, argv: List[str]) -> "CommandBatcher":
        self.commands.append(list(argv))
        return self

    def execute(self) -> int:
        if not self.commands:
            return 0
        self._executed = True
        return execute_batch(self.commands, root=self.root)


class TCBatcher:
    """TC command batching with argv lists."""

    def __init__(self, tc_bin: str, interface: str):
        self.tc_bin = tc_bin
        self.interface = interface
        self._cmds: List[List[str]] = []

    def add_class(self, class_id: int, rate: str, burst: str) -> "TCBatcher":
        self._cmds.append([
            self.tc_bin, "class", "add", "dev", self.interface,
            "parent", "1:0", "classid", "1:{}".format(class_id),
            "htb", "rate", rate, "ceil", burst,
        ])
        return self

    def delete_class(self, class_id: int) -> "TCBatcher":
        self._cmds.append([
            self.tc_bin, "class", "del", "dev", self.interface,
            "1:{}".format(class_id),
        ])
        return self

    def execute(self) -> int:
        return execute_batch(self._cmds, root=True)


class IPTablesBatcher:
    """iptables command batching with argv lists."""

    def __init__(self, iptables_bin: str):
        self.iptables_bin = iptables_bin
        self._cmds: List[List[str]] = []

    def mark_postrouting(self, src_ip: str, mark: int) -> "IPTablesBatcher":
        self._cmds.append([
            self.iptables_bin, "-t", "mangle", "-A", "POSTROUTING",
            "-s", src_ip, "-j", "MARK", "--set-mark", str(mark),
        ])
        return self

    def forward_drop(self, direction: str, ip: str) -> "IPTablesBatcher":
        self._cmds.append([
            self.iptables_bin, "-t", "filter", "-A", "FORWARD",
            "-{}".format(direction), ip, "-j", "DROP",
        ])
        return self

    def execute(self) -> int:
        return execute_batch(self._cmds, root=True)

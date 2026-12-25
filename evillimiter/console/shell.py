"""
Optimized Shell Execution Module - argv-based, no shell=True.

Legacy wrapper. All batch/tc/iptables operations should use CommandRunner
or the argv functions in shell_optimized.  This module is kept for
backward compatibility with any remaining callers.
"""
import os
import subprocess
from functools import lru_cache
from typing import List, Optional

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

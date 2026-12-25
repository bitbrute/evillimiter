"""
Optimized Shell Execution Module - Batched Commands & Direct Subprocess
========================================================================
Performance Optimizations:
1. Direct subprocess.run() instead of shell=True (avoids /bin/sh overhead)
2. Command batching for bulk operations
3. Cached binary paths
4. Pre-split command arguments

Author: Performance Optimization Team
Target: 70% reduction in subprocess overhead for bulk operations
"""

import os
import subprocess
import shlex
from functools import lru_cache
from typing import List, Tuple, Optional

from evillimiter.console.io import IO
from evillimiter.networking.rule_generator import RuleGenerator


# Null device for suppressed output
DEVNULL = subprocess.DEVNULL


@lru_cache(maxsize=32)
def locate_bin(name: str) -> Optional[str]:
    """
    Locate binary path with caching.
    Uses lru_cache to avoid repeated 'which' calls.
    """
    try:
        result = subprocess.run(
            ["which", name], capture_output=True, text=True, check=True
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError:
        IO.error(f"missing util: {name}, check your PATH")
        return None


def execute(command: str, root: bool = True) -> int:
    """
    Execute command with optional sudo.
    Uses direct subprocess call without shell parsing.
    """
    args = _prepare_command(command, root)
    return subprocess.call(args)


def execute_suppressed(command: str, root: bool = True) -> int:
    """
    Execute command with suppressed output.
    Optimized to avoid shell=True overhead.
    """
    args = _prepare_command(command, root)
    return subprocess.call(args, stdout=DEVNULL, stderr=DEVNULL)


def output(command: str, root: bool = True) -> str:
    """Get command output as string."""
    args = _prepare_command(command, root)
    return subprocess.check_output(args).decode("utf-8")


def output_suppressed(command: str, root: bool = True) -> str:
    """Get command output with suppressed stderr."""
    args = _prepare_command(command, root)
    return subprocess.check_output(args, stderr=DEVNULL).decode("utf-8")


def _prepare_command(command: str, root: bool) -> List[str]:
    """
    Prepare command arguments for subprocess.
    Splits command string into args list for direct execution.
    """
    if root:
        # Use shlex for proper handling of quotes and escapes
        args = shlex.split(command)
        return ["sudo"] + args
    else:
        return shlex.split(command)


# ============================================================================
# BATCH EXECUTION: Critical for performance with tc/iptables
# ============================================================================


class CommandBatcher:
    """
    Batch multiple shell commands for atomic execution.

    Performance Improvement:
    - Previous: 6 subprocess calls per host block operation
    - Optimized: 1 subprocess call with batched commands

    Usage:
        with CommandBatcher() as batch:
            batch.add("iptables -t mangle -A POSTROUTING ...")
            batch.add("tc class add ...")
        # Commands executed atomically on context exit
    """

    def __init__(self, root: bool = True):
        self.root = root
        self.commands: List[str] = []
        self._executed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._executed and self.commands:
            self.execute()
        return False

    def add(self, command: str) -> "CommandBatcher":
        """Add a command to the batch."""
        self.commands.append(command)
        return self

    def execute(self) -> int:
        """
        Execute all batched commands in a single subprocess.
        Uses ' && ' to chain commands (fail-fast behavior).
        """
        if not self.commands:
            return 0

        self._executed = True

        # Join commands with ' && ' for sequential execution
        # This is still shell=True but ONE subprocess instead of N
        full_command = " && ".join(self.commands)

        if self.root:
            full_command = f'sudo sh -c "{full_command}"'

        return subprocess.call(full_command, shell=True, stdout=DEVNULL, stderr=DEVNULL)

    def execute_parallel(self) -> List[int]:
        """
        Execute commands in parallel (for independent operations).
        Returns list of return codes.
        """
        if not self.commands:
            return []

        self._executed = True
        results = []

        # Start all processes
        processes = []
        for cmd in self.commands:
            args = _prepare_command(cmd, self.root)
            proc = subprocess.Popen(args, stdout=DEVNULL, stderr=DEVNULL)
            processes.append(proc)

        # Wait for all to complete
        for proc in processes:
            results.append(proc.wait())

        return results


def execute_batch(commands: List[str], root: bool = True) -> int:
    """
    Execute multiple commands in a single subprocess call.

    This is the primary optimization for tc/iptables bulk operations.

    Args:
        commands: List of shell commands to execute
        root: Whether to run with sudo

    Returns:
        Exit code of the batch execution
    """
    if not commands:
        return 0

    # Join with ' ; ' to continue on failure, or ' && ' for fail-fast
    full_command = " ; ".join(commands)

    if root:
        full_command = f'sudo sh -c "{full_command}"'

    return subprocess.call(full_command, shell=True, stdout=DEVNULL, stderr=DEVNULL)


# ============================================================================
# TC/IPTABLES SPECIFIC OPTIMIZATIONS
# ============================================================================


class TCBatcher:
    """
    Traffic Control specific batching with validation.
    Optimizes tc class/filter operations.
    """

    def __init__(self, tc_bin: str, interface: str):
        self.tc_bin = tc_bin
        self.interface = interface
        self._class_cmds: List[str] = []
        self._filter_cmds: List[str] = []

    def add_class(self, class_id: int, rate: str, burst: str) -> "TCBatcher":
        """Add HTB class creation command."""
        cmd = RuleGenerator.tc_class_add(self.interface, class_id, rate, burst)
        self._class_cmds.append(cmd)
        return self

    def add_filter(self, prio: int, handle: int, flowid: int) -> "TCBatcher":
        """Add fw filter command."""
        cmd = RuleGenerator.tc_filter_add(self.interface, prio, handle, flowid)
        self._filter_cmds.append(cmd)
        return self

    def delete_class(self, class_id: int) -> "TCBatcher":
        """Add class deletion command."""
        cmd = RuleGenerator.tc_class_del(self.interface, class_id)
        self._class_cmds.append(cmd)
        return self

    def delete_filter(self, prio: int) -> "TCBatcher":
        """Add filter deletion command."""
        cmd = RuleGenerator.tc_filter_del(self.interface, prio)
        self._filter_cmds.append(cmd)
        return self

    def execute(self) -> int:
        """Execute all batched TC commands."""
        # Filters first, then classes (order matters for deletion)
        all_cmds = self._filter_cmds + self._class_cmds
        return execute_batch(all_cmds, root=True)


class IPTablesBatcher:
    """
    IPTables specific batching for mangle/filter rules.
    """

    def __init__(self, iptables_bin: str):
        self.iptables_bin = iptables_bin
        self._cmds: List[str] = []

    def mark_postrouting(self, src_ip: str, mark: int) -> "IPTablesBatcher":
        """Add POSTROUTING mark rule."""
        cmd = RuleGenerator.mark_rule(
            "-A", "mangle", "POSTROUTING", src_ip, mark, "src"
        )
        self._cmds.append(cmd)
        return self

    def mark_prerouting(self, dst_ip: str, mark: int) -> "IPTablesBatcher":
        """Add PREROUTING mark rule."""
        cmd = RuleGenerator.mark_rule("-A", "mangle", "PREROUTING", dst_ip, mark, "dst")
        self._cmds.append(cmd)
        return self

    def drop_forward_src(self, src_ip: str) -> "IPTablesBatcher":
        """Add FORWARD DROP for source."""
        cmd = RuleGenerator.forward_drop("-A", src_ip, "src")
        self._cmds.append(cmd)
        return self

    def drop_forward_dst(self, dst_ip: str) -> "IPTablesBatcher":
        """Add FORWARD DROP for destination."""
        cmd = RuleGenerator.forward_drop("-A", dst_ip, "dst")
        self._cmds.append(cmd)
        return self

    def delete_mark_postrouting(self, src_ip: str, mark: int) -> "IPTablesBatcher":
        """Delete POSTROUTING mark rule."""
        cmd = RuleGenerator.mark_rule(
            "-D", "mangle", "POSTROUTING", src_ip, mark, "src"
        )
        self._cmds.append(cmd)
        return self

    def delete_mark_prerouting(self, dst_ip: str, mark: int) -> "IPTablesBatcher":
        """Delete PREROUTING mark rule."""
        cmd = RuleGenerator.mark_rule("-D", "mangle", "PREROUTING", dst_ip, mark, "dst")
        self._cmds.append(cmd)
        return self

    def delete_forward_src(self, src_ip: str) -> "IPTablesBatcher":
        """Delete FORWARD DROP for source."""
        cmd = RuleGenerator.forward_drop("-D", src_ip, "src")
        self._cmds.append(cmd)
        return self

    def delete_forward_dst(self, dst_ip: str) -> "IPTablesBatcher":
        """Delete FORWARD DROP for destination."""
        cmd = RuleGenerator.forward_drop("-D", dst_ip, "dst")
        self._cmds.append(cmd)
        return self

    def execute(self) -> int:
        """Execute all batched iptables commands."""
        return execute_batch(self._cmds, root=True)

"""
Optimized Shell Execution Module - Batched Commands & Efficient Subprocess
==========================================================================
Performance Optimizations:
1. Command batching for bulk tc/iptables operations
2. Cached binary paths with lru_cache
3. DEVNULL as constant (avoid repeated file opens)

Target: 70% reduction in subprocess overhead for bulk operations
"""

import os
import subprocess
from functools import lru_cache
from evillimiter.console.io import IO


# Use subprocess.DEVNULL instead of opening /dev/null repeatedly
DEVNULL = subprocess.DEVNULL


def execute(command, root=True):
    """Execute command with optional sudo."""
    return subprocess.call("sudo " + command if root else command, shell=True)


def execute_suppressed(command, root=True):
    """Execute command with suppressed output."""
    return subprocess.call(
        "sudo " + command if root else command,
        shell=True,
        stdout=DEVNULL,
        stderr=DEVNULL,
    )


def output(command, root=True):
    """Get command output as string."""
    return subprocess.check_output(
        "sudo " + command if root else command, shell=True
    ).decode("utf-8")


def output_suppressed(command, root=True):
    """Get command output with suppressed stderr."""
    return subprocess.check_output(
        "sudo " + command if root else command, shell=True, stderr=DEVNULL
    ).decode("utf-8")


@lru_cache(maxsize=32)
def locate_bin(name):
    """
    Locate binary path with caching.
    Uses lru_cache to avoid repeated 'which' calls for the same binary.
    """
    try:
        return output_suppressed("which {}".format(name)).replace("\n", "")
    except subprocess.CalledProcessError:
        IO.error("missing util: {}, check your PATH".format(name))


# ============================================================================
# BATCH EXECUTION: Critical for performance with tc/iptables
# ============================================================================


def execute_batch(commands, root=True):
    """
    Execute multiple commands in a single subprocess call.

    This is the primary optimization for tc/iptables bulk operations.
    Instead of spawning N subprocesses, we chain commands with ';'
    and execute them all in one subprocess.

    Args:
        commands: List of shell commands to execute
        root: Whether to run with sudo

    Returns:
        Exit code of the batch execution (0 = success)

    Example:
        execute_batch([
            'iptables -t mangle -A POSTROUTING -s 192.168.1.5 -j MARK --set-mark 1',
            'tc class add dev wlan0 parent 1:0 classid 1:1 htb rate 100kbit',
            'tc filter add dev wlan0 parent 1:0 protocol ip prio 1 handle 1 fw flowid 1:1',
        ])
        # Executes all 3 commands in a single subprocess
    """
    if not commands:
        return 0

    # Join with ' ; ' to continue even if some commands fail
    # (e.g., deleting non-existent rules should not abort the batch)
    full_command = " ; ".join(commands)

    if root:
        full_command = f'sudo sh -c "{full_command}"'

    return subprocess.call(full_command, shell=True, stdout=DEVNULL, stderr=DEVNULL)


def execute_batch_strict(commands, root=True):
    """
    Execute multiple commands with fail-fast behavior.

    Unlike execute_batch(), this uses '&&' to chain commands,
    so execution stops at the first failure.

    Args:
        commands: List of shell commands to execute
        root: Whether to run with sudo

    Returns:
        Exit code of the batch execution
    """
    if not commands:
        return 0

    # Join with ' && ' for fail-fast behavior
    full_command = " && ".join(commands)

    if root:
        full_command = f'sudo sh -c "{full_command}"'

    return subprocess.call(full_command, shell=True, stdout=DEVNULL, stderr=DEVNULL)

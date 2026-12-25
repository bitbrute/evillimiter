"""
Bulletproof Graceful Shutdown - Network Safety Watchdog
=======================================================
Enterprise-grade cleanup system that ensures network state restoration
even when the application crashes, is killed, or interrupted.

Author: Network Security Operations Team
Architecture: Signal-based atomic cleanup with atexit fallback
"""

import sys
import signal
import atexit
import subprocess
import threading
import shlex
from typing import Optional, Callable, List, Set
from dataclasses import dataclass

from evillimiter.console.io import IO
from evillimiter.networking.ipset_manager import get_ipset_manager
from evillimiter.networking.rule_generator import RuleGenerator


@dataclass
class NetworkState:
    """Tracks the original network configuration for restoration."""

    ip_forward_enabled: bool = False
    interface: str = ""
    qdisc_exists: bool = False
    original_ip_forward_state: Optional[str] = None

    @property
    def original_ip_forward_value(self) -> Optional[str]:
        """Backward-compatible alias for older callers."""
        return self.original_ip_forward_state

    @original_ip_forward_value.setter
    def original_ip_forward_value(self, value: Optional[str]) -> None:
        self.original_ip_forward_state = value


class CleanupManager:
    """
    Bulletproof Cleanup Manager
    ===========================

    Safety-first network state manager that guarantees cleanup execution
    regardless of how the application terminates.

    Features:
    ---------
    - Signal interception (SIGINT, SIGTERM, SIGHUP, SIGQUIT)
    - Atexit registration (fallback for normal exits)
    - Atomic cleanup operations (fail-safe execution)
    - Thread-safe shutdown coordination
    - Comprehensive iptables/tc restoration

    Cleanup Order:
    --------------
    1. Execute stop callbacks for managed services (ARPSpoofer, Monitor, etc.)
    2. Wait for registered background threads to exit cleanly
    3. Remove tool-owned iptables/ipset rules only
    4. Delete tc qdisc (traffic control)
    5. Restore ip_forward to original state
    6. Log completion

    Usage:
    ------
    >>> cleanup_mgr = CleanupManager(interface='eth0')
    >>> cleanup_mgr.register_thread(arp_spoofer)
    >>> cleanup_mgr.register_thread(bandwidth_monitor)
    >>> cleanup_mgr.activate()  # Installs signal handlers
    """

    _instance: Optional["CleanupManager"] = None
    _instance_lock = threading.RLock()

    def __init__(self, interface: str, verbose: bool = True):
        """
        Initialize the cleanup manager.

        Args:
            interface: Network interface to manage (e.g., 'eth0', 'wlan0')
            verbose: Enable detailed logging
        """
        if getattr(self, "_initialized", False):
            return

        self.interface = interface
        self.verbose = verbose
        self.state = NetworkState(interface=interface)

        # Thread management
        self.managed_threads: List[threading.Thread] = []
        self.thread_stop_callbacks: List[Callable] = []

        # Cleanup lock (prevent concurrent cleanup)
        self._cleanup_lock = threading.Lock()
        self._cleanup_started = False
        self._is_cleaned_up = False

        # Signal handler tracking
        self._signals_registered = False

        self.capture_initial_state()
        self._initialized = True

    def __new__(cls, *args, **kwargs):
        with cls._instance_lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
            return cls._instance

    def capture_initial_state(self) -> None:
        """
        Capture the original network state before modifications.
        Should be called BEFORE any network manipulation.
        """
        try:
            # Capture IP forwarding state
            with open("/proc/sys/net/ipv4/ip_forward", "r") as f:
                self.state.original_ip_forward_state = f.read().strip()
                self.state.ip_forward_enabled = (
                    self.state.original_ip_forward_state == "1"
                )

            if self.verbose:
                IO.info(
                    f"[Cleanup] Captured initial state: ip_forward={self.state.original_ip_forward_state}"
                )

        except Exception as e:
            IO.error(f"[Cleanup] Failed to capture initial state: {e}")

    def register_thread(self, thread: threading.Thread) -> None:
        """
        Register a background thread for managed shutdown.

        Args:
            thread: Thread object to manage
        """
        if thread not in self.managed_threads:
            self.managed_threads.append(thread)
            if self.verbose:
                IO.info(f"[Cleanup] Registered thread: {thread.name}")

    def register_stop_callback(self, callback: Callable) -> None:
        """
        Register a callback function to stop a service/object.
        Useful for objects that don't expose a thread but need cleanup.

        Args:
            callback: Function to call during cleanup (e.g., spoofer.stop())
        """
        if callback not in self.thread_stop_callbacks:
            self.thread_stop_callbacks.append(callback)
            if self.verbose:
                IO.info(f"[Cleanup] Registered stop callback: {callback.__name__}")

    def activate(self) -> None:
        """
        Activate the cleanup manager by installing signal handlers and atexit.
        Must be called AFTER all threads are registered.
        """
        if self._signals_registered:
            IO.warning("[Cleanup] Already activated!")
            return

        # Register signal handlers
        signals_to_catch = [
            signal.SIGINT,  # Ctrl+C
            signal.SIGTERM,  # kill command
            signal.SIGHUP,  # Terminal closed
            signal.SIGQUIT,  # Ctrl+\
        ]

        for sig in signals_to_catch:
            signal.signal(sig, self._signal_handler)

        # Register atexit handler (fallback)
        atexit.register(self._atexit_handler)

        self._signals_registered = True

        if self.verbose:
            IO.ok("[Cleanup] ✓ Signal handlers installed")
            IO.ok("[Cleanup] ✓ Atexit handler registered")
            IO.ok("[Cleanup] ✓ Safety watchdog is active")

    def _signal_handler(self, signum: int, frame) -> None:
        """
        Handle incoming termination signals.

        Args:
            signum: Signal number
            frame: Current stack frame
        """
        signal_names = {
            signal.SIGINT: "SIGINT (Ctrl+C)",
            signal.SIGTERM: "SIGTERM (kill)",
            signal.SIGHUP: "SIGHUP (terminal closed)",
            signal.SIGQUIT: "SIGQUIT (Ctrl+\\)",
        }

        signal_name = signal_names.get(signum, f"Signal {signum}")

        IO.spacer()
        IO.info(f"[Cleanup] Received {signal_name}")
        IO.info("[Cleanup] Initiating graceful shutdown...")

        self.perform_cleanup()

        # Exit cleanly
        sys.exit(0)

    def _atexit_handler(self) -> None:
        """
        Atexit fallback handler for normal program termination.
        """
        if not self._is_cleaned_up:
            if self.verbose:
                IO.info("[Cleanup] Atexit handler triggered")
            self.perform_cleanup()

    def perform_cleanup(self) -> None:
        """
        Execute the atomic cleanup sequence.
        Thread-safe and idempotent (can be called multiple times safely).
        """
        with self._cleanup_lock:
            if self._is_cleaned_up or self._cleanup_started:
                return

            self._cleanup_started = True

        if self.verbose:
            IO.spacer()
            IO.ok("═" * 60)
            IO.ok("INITIATING CLEANUP SEQUENCE")
            IO.ok("═" * 60)

        # Step 1: Execute stop callbacks so workers can exit on their own.
        self._execute_stop_callbacks()

        # Step 2: Wait for registered background threads to exit.
        self._stop_threads()

        # Step 3: Remove only the tool-owned iptables/ipset rules
        self._remove_tool_rules()

        # Step 4: Delete tc qdisc
        self._delete_qdisc()

        # Step 5: Restore IP forwarding
        self._restore_ip_forward()

        with self._cleanup_lock:
            self._is_cleaned_up = True

        if self.verbose:
            IO.ok("═" * 60)
            IO.ok("✓ CLEANUP COMPLETE - Network state restored")
            IO.ok("═" * 60)
            IO.spacer()

    def _execute_cleanup(self) -> None:
        """Backward-compatible alias for older callers."""
        self.perform_cleanup()

    def _stop_threads(self) -> None:
        """
        Stop all registered background threads gracefully.
        """
        if not self.managed_threads:
            return

        if self.verbose:
            IO.ok(
                f"[Step 1/5] Stopping {len(self.managed_threads)} background threads..."
            )

        for thread in self.managed_threads:
            try:
                if thread.is_alive():
                    # Note: Threads should implement their own stop mechanism
                    # This is just a join with timeout
                    thread.join(timeout=0.5)

                    if thread.is_alive():
                        IO.error(f"  ⚠ Thread {thread.name} did not stop gracefully")
                    else:
                        if self.verbose:
                            IO.ok(f"  ✓ Stopped: {thread.name}")
            except Exception as e:
                IO.error(f"  ✗ Error stopping thread {thread.name}: {e}")

    def _execute_stop_callbacks(self) -> None:
        """
        Execute all registered stop callbacks.
        """
        if not self.thread_stop_callbacks:
            return

        if self.verbose:
            IO.ok(
                f"[Step 2/5] Executing {len(self.thread_stop_callbacks)} stop callbacks..."
            )

        for callback in self.thread_stop_callbacks:
            try:
                callback()
                if self.verbose:
                    IO.ok(f"  ✓ Executed: {callback.__name__}")
            except Exception as e:
                IO.error(f"  ✗ Callback {callback.__name__} failed: {e}")

    def _remove_tool_rules(self) -> None:
        """
        Remove only the exact iptables/ipset rules owned by this tool.
        """
        if self.verbose:
            IO.ok("[Step 3/5] Removing tool-owned iptables/ipset rules...")

        # NOTE:
        # `Limiter.cleanup()` is the single source of truth for removing the
        # evillimiter_blocked ipset and its associated iptables rule. Keeping
        # that removal here causes redundant cleanup and noisy "doesn't exist"
        # warnings during shutdown. Only non-limiter-owned rules should be
        # managed here.
        commands = []

        for cmd in commands:
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    if self.verbose:
                        IO.ok(f"  ✓ Removed rule: {' '.join(cmd)}")
                else:
                    stderr = (result.stderr or "").strip()
                    if (
                        "No such file" in stderr
                        or "Bad rule" in stderr
                        or "not found" in stderr
                    ):
                        if self.verbose:
                            IO.ok(f"  ✓ Rule already absent: {' '.join(cmd)}")
                    else:
                        if self.verbose:
                            IO.warning(f"  ⚠ Failed to remove rule: {stderr}")
            except subprocess.TimeoutExpired:
                IO.warning(f"  ⚠ Timeout removing rule: {' '.join(cmd)}")
            except Exception as e:
                IO.warning(f"  ⚠ Error removing rule {' '.join(cmd)}: {e}")

        try:
            get_conntrack_manager().disable_all_notrack()
        except Exception as e:
            if self.verbose:
                IO.warning(f"  ⚠ Conntrack cleanup skipped: {e}")

        # Intentionally do NOT destroy the evillimiter_blocked ipset here.
        # The limiter owns that lifecycle and already cleaned it up.

    def _delete_qdisc(self) -> None:
        """
        Delete the root tc qdisc on the interface.
        This removes all traffic control rules.
        """
        if self.verbose:
            IO.ok(f"[Step 4/5] Deleting tc qdisc on {self.interface}...")

        try:
            # Delete root qdisc
            result = subprocess.run(
                ["tc", "qdisc", "del", "dev", self.interface, "root"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            # tc returns non-zero if qdisc doesn't exist, which is fine
            if result.returncode == 0:
                if self.verbose:
                    IO.ok(f"  ✓ Deleted tc qdisc on {self.interface}")
            else:
                # Check if error is "RTNETLINK answers: No such file or directory"
                if (
                    "No such file or directory" in result.stderr
                    or "Cannot find device" in result.stderr
                ):
                    if self.verbose:
                        IO.ok(f"  ✓ No qdisc to delete on {self.interface}")
                else:
                    if self.verbose:
                        IO.error(f"  ⚠ tc qdisc delete: {result.stderr.strip()}")

        except subprocess.TimeoutExpired:
            IO.error("  ✗ Timeout deleting tc qdisc")
        except Exception as e:
            IO.error(f"  ✗ Error deleting tc qdisc: {e}")

    def _restore_ip_forward(self) -> None:
        """
        Restore IP forwarding to its original state.
        """
        if self.verbose:
            IO.ok("[Step 5/5] Restoring IP forwarding state...")

        if self.state.original_ip_forward_state is None:
            if self.verbose:
                IO.error("  ⚠ Original IP forward state unknown, skipping")
            return

        try:
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write(self.state.original_ip_forward_state)

            if self.verbose:
                IO.ok(
                    f"  ✓ Restored ip_forward to: {self.state.original_ip_forward_state}"
                )

        except Exception as e:
            IO.error(f"  ✗ Failed to restore ip_forward: {e}")

    def manual_cleanup(self) -> None:
        """
        Manually trigger cleanup (for explicit cleanup requests).
        """
        if self.verbose:
            IO.ok("[Cleanup] Manual cleanup requested")
        self.perform_cleanup()


# ============================================================================
# Convenience Functions (For Easy Integration)
# ============================================================================

# Global cleanup manager instance
_global_cleanup_manager: Optional[CleanupManager] = None


def initialize_cleanup(interface: str, verbose: bool = True) -> CleanupManager:
    """
    Initialize and activate the global cleanup manager.

    Args:
        interface: Network interface to manage
        verbose: Enable detailed logging

    Returns:
        CleanupManager instance

    Example:
        >>> cleanup_mgr = initialize_cleanup('eth0')
        >>> cleanup_mgr.register_stop_callback(arp_spoofer.stop)
    """
    global _global_cleanup_manager

    _global_cleanup_manager = CleanupManager(interface, verbose)
    _global_cleanup_manager.activate()

    return _global_cleanup_manager


def get_cleanup_manager() -> Optional[CleanupManager]:
    """
    Get the global cleanup manager instance.

    Returns:
        CleanupManager instance or None if not initialized
    """
    return _global_cleanup_manager


def emergency_cleanup(interface: str) -> None:
    """
    Emergency cleanup function that can be called independently.
    Use this if the main cleanup system fails.

    Args:
        interface: Network interface to clean
    """
    IO.ok("[Emergency Cleanup] Executing emergency network restoration...")

    manager = get_cleanup_manager()
    if manager is not None:
        manager.perform_cleanup()
        return

    # Safe fallback: remove only the tool-owned qdisc and known rule.
    subprocess.run(
        ["tc", "qdisc", "del", "dev", interface, "root"], capture_output=True
    )
    subprocess.run(
        shlex.split(RuleGenerator.set_match_reject("-D", "evillimiter_blocked", "dst")),
        capture_output=True,
    )

    try:
        get_ipset_manager().destroy_set("evillimiter_blocked")
    except Exception:
        pass

    try:
        get_conntrack_manager().disable_all_notrack()
    except Exception:
        pass

    IO.ok("[Emergency Cleanup] Complete")


# ============================================================================
# PHASE 2 ADDITION: Conntrack Bypass Manager
# ============================================================================


class ConntrackBypassManager:
    """
    **PHASE 2 ADDITION:** Manages NOTRACK rules to prevent conntrack table exhaustion.

    Problem: During MITM/ARP spoofing of targets, all their traffic flows through the
    attacker's host. The kernel's connection tracking (nf_conntrack) table fills up with
    victim traffic entries, consuming hundreds of MB of RAM and eventually crashing the
    attacker's internet connection within seconds.

    Solution: Use iptables NOTRACK rules in the 'raw' table (executes BEFORE conntrack
    processing) to bypass connection tracking for victim traffic entirely. The kernel will
    forward packets without tracking them, preventing table exhaustion.

    Command:
      iptables -t raw -I PREROUTING -m mac --mac-source <VICTIM_MAC> -j CT --notrack

    Effect:
    - Victim traffic flows through without being tracked by kernel
    - Saves ~500 bytes per victim connection = 100s of MB with 100+ victims
    - Enables attacker to maintain stable connection while spoofing 100+ devices
    - Zero performance impact (actually improves performance)
    """

    def __init__(self):
        self._notrack_hosts: Set[str] = set()
        self._enabled = False

    def enable_notrack(self, mac_address: str) -> bool:
        """
        Add NOTRACK rule for a specific MAC address (victim device).

        Args:
            mac_address: MAC address of victim (e.g., '00:11:22:33:44:55')

        Returns:
            True if rule added successfully, False otherwise
        """
        if mac_address in self._notrack_hosts:
            return True

        try:
            # Insert NOTRACK rule in raw table PREROUTING (before conntrack processing)
            cmd = shlex.split(RuleGenerator.notrack_rule("-I", mac_address))

            subprocess.run(cmd, check=True, capture_output=True, timeout=2)
            self._notrack_hosts.add(mac_address)
            self._enabled = True

            if True:  # verbose
                IO.ok(f"[Conntrack] NOTRACK enabled for {mac_address}")
            return True

        except subprocess.CalledProcessError as e:
            IO.warning(f"[Conntrack] Failed to add NOTRACK rule for {mac_address}: {e}")
            return False
        except Exception as e:
            IO.error(f"[Conntrack] Unexpected error in NOTRACK setup: {e}")
            return False

    def disable_notrack(self, mac_address: str) -> bool:
        """
        Remove NOTRACK rule for a specific MAC address.

        Args:
            mac_address: MAC address of device

        Returns:
            True if rule removed successfully, False otherwise
        """
        if mac_address not in self._notrack_hosts:
            return True

        try:
            # Delete NOTRACK rule from raw table PREROUTING
            cmd = shlex.split(RuleGenerator.notrack_rule("-D", mac_address))

            subprocess.run(cmd, check=True, capture_output=True, timeout=2)
            self._notrack_hosts.discard(mac_address)

            if not self._notrack_hosts:
                self._enabled = False

            IO.ok(f"[Conntrack] NOTRACK disabled for {mac_address}")
            return True

        except subprocess.CalledProcessError:
            # Rule might not exist, that's OK
            return True
        except Exception as e:
            IO.error(f"[Conntrack] Error removing NOTRACK rule: {e}")
            return False

    def disable_all_notrack(self) -> None:
        """Remove all NOTRACK rules during cleanup."""
        had_rules = bool(self._notrack_hosts)

        for mac_address in list(self._notrack_hosts):
            self.disable_notrack(mac_address)

        if had_rules:
            IO.ok("[Conntrack] All NOTRACK rules removed")

    def is_enabled(self) -> bool:
        """Check if NOTRACK bypass is currently active."""
        return self._enabled

    def get_active_rules(self) -> List[str]:
        """Get list of MACs with active NOTRACK rules."""
        return list(self._notrack_hosts)


# Global Conntrack manager instance
_global_conntrack_manager: Optional[ConntrackBypassManager] = None


def get_conntrack_manager() -> ConntrackBypassManager:
    """Get or create the global Conntrack bypass manager instance."""
    global _global_conntrack_manager
    if _global_conntrack_manager is None:
        _global_conntrack_manager = ConntrackBypassManager()
    return _global_conntrack_manager

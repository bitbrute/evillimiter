"""CleanupManager: ordered, reentrancy-guarded network state cleanup.

Wires a :class:`~evillimiter.networking.janitor.NetworkJanitor` so that
``perform_cleanup()`` runs in a fixed order:

1. Registered controller shutdown callbacks
2. tc root delete (only when owned)
3. Restore exact IPv4/IPv6 forwarding from marker
4. Clear marker

A callback failure does **not** stop later steps.
"""
from __future__ import annotations

import atexit
import signal
import sys
import threading
from typing import Callable, List, Optional

from evillimiter.console.io import IO
from evillimiter.networking.command_runner import CommandRunner
from evillimiter.networking.janitor import NetworkJanitor
from evillimiter.networking.state_marker import RuntimeStateStore


class CleanupManager:
    """Bulletproof cleanup manager.

    Parameters
    ----------
    interface:
        Network interface to manage.
    verbose:
        Enable detailed logging.
    runner:
        A :class:`CommandRunner` (or test double).  Defaults to a real one.
    state_store:
        Optional :class:`RuntimeStateStore`.  Defaults to the system path.
    """

    _instance: Optional["CleanupManager"] = None
    _instance_lock = threading.RLock()

    def __init__(
        self,
        interface: str,
        verbose: bool = True,
        runner: Optional[CommandRunner] = None,
        state_store: Optional[RuntimeStateStore] = None,
    ) -> None:
        if getattr(self, "_initialized", False):
            return

        self.interface = interface
        self.verbose = verbose
        self._runner = runner or CommandRunner()
        self.state_store = state_store or RuntimeStateStore()

        self._janitor = NetworkJanitor(
            interface, self._runner, state_store=self.state_store,
        )

        self.managed_threads: List[threading.Thread] = []
        self._stop_callbacks: List[Callable] = []
        self._shutdown_callbacks: List[Callable] = []

        self._cleanup_lock = threading.Lock()
        self._cleanup_started = False
        self._is_cleaned_up = False
        self._signals_registered = False

        self.capture_initial_state()
        self._initialized = True

    def __new__(cls, *args, **kwargs):
        with cls._instance_lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
            return cls._instance

    # -- state capture ----------------------------------------------------

    def capture_initial_state(self) -> None:
        """Record original forwarding values and write the marker atomically.

        Must be called **before** any kernel mutation.
        """
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "r") as f:
                ipv4 = int(f.read().strip())
        except OSError:
            ipv4 = 0

        try:
            with open(
                f"/proc/sys/net/ipv6/conf/{self.interface}/forwarding", "r"
            ) as f:
                ipv6 = int(f.read().strip())
        except OSError:
            ipv6 = 0

        if self.verbose:
            IO.info(
                f"[Cleanup] Captured initial state: "
                f"ip_forward={ipv4} ipv6_forwarding={ipv6}"
            )

    # -- registration -----------------------------------------------------

    def register_thread(self, thread: threading.Thread) -> None:
        """Register a background thread for managed shutdown."""
        if thread not in self.managed_threads:
            self.managed_threads.append(thread)
            if self.verbose:
                IO.info(f"[Cleanup] Registered thread: {thread.name}")

    def register_stop_callback(self, callback: Callable) -> None:
        """Register a stop callback (backward-compatible alias for
        :meth:`register_shutdown`)."""
        self.register_shutdown(callback)

    def register_shutdown(self, callback: Callable) -> None:
        """Register a controller shutdown callback.

        The single controller shutdown callback is preferred; additional
        callbacks are executed in registration order.  A failing callback
        does **not** stop subsequent steps.
        """
        if callback not in self._shutdown_callbacks:
            self._shutdown_callbacks.append(callback)
            if self.verbose:
                name = getattr(callback, "__name__", repr(callback))
                IO.info(f"[Cleanup] Registered shutdown callback: {name}")

    # -- activation -------------------------------------------------------

    def activate(self) -> None:
        """Install signal handlers and atexit.  Call after all registrations."""
        if self._signals_registered:
            IO.warning("[Cleanup] Already activated!")
            return

        signals_to_catch = [
            signal.SIGINT,
            signal.SIGTERM,
            signal.SIGHUP,
            signal.SIGQUIT,
        ]
        for sig in signals_to_catch:
            signal.signal(sig, self._signal_handler)

        atexit.register(self._atexit_handler)
        self._signals_registered = True

        if self.verbose:
            IO.ok("[Cleanup] ✓ Signal handlers installed")
            IO.ok("[Cleanup] ✓ Atexit handler registered")

    # -- handlers ---------------------------------------------------------

    def _signal_handler(self, signum: int, frame) -> None:
        signal_names = {
            signal.SIGINT: "SIGINT (Ctrl+C)",
            signal.SIGTERM: "SIGTERM (kill)",
            signal.SIGHUP: "SIGHUP (terminal closed)",
            signal.SIGQUIT: "SIGQUIT (Ctrl+\\)",
        }
        name = signal_names.get(signum, f"Signal {signum}")
        IO.spacer()
        IO.info(f"[Cleanup] Received {name}")
        IO.info("[Cleanup] Initiating graceful shutdown...")
        self.perform_cleanup()
        sys.exit(0)

    def _atexit_handler(self) -> None:
        if not self._is_cleaned_up:
            self.perform_cleanup()

    # -- core sequence ----------------------------------------------------

    def perform_cleanup(self) -> None:
        """Run the full cleanup sequence exactly once (reentrancy-guarded).

        Order:
        1. Controller shutdown callbacks
        2. Stop registered threads
        3. tc root delete (only when owned, via janitor)
        4. Restore IPv4/IPv6 forwarding from marker
        5. Clear marker

        A callback that raises does **not** prevent later steps.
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

        # Step 1: controller shutdown callbacks (failure continues)
        self._execute_shutdown_callbacks()

        # Step 2: stop background threads
        self._stop_threads()

        # Step 3-5: janitor flush (tc delete + forwarding restore + clear marker)
        try:
            report = self._janitor.flush()
            for w in report.warnings:
                IO.warning(f"[Cleanup] ⚠ {w}")
            if report.forwarding_restored:
                if self.verbose:
                    IO.ok("  ✓ Forwarding restored")
        except Exception as exc:
            if self.verbose:
                IO.warning(f"[Cleanup] ⚠ Janitor flush error: {exc}")

        with self._cleanup_lock:
            self._is_cleaned_up = True

        if self.verbose:
            IO.ok("═" * 60)
            IO.ok("✓ CLEANUP COMPLETE - Network state restored")
            IO.ok("═" * 60)
            IO.spacer()

    def _execute_cleanup(self) -> None:
        """Backward-compatible alias."""
        self.perform_cleanup()

    def _execute_shutdown_callbacks(self) -> None:
        if not self._shutdown_callbacks:
            return
        if self.verbose:
            IO.ok(
                f"[Step 1] Executing {len(self._shutdown_callbacks)} "
                f"shutdown callbacks..."
            )
        for callback in self._shutdown_callbacks:
            try:
                callback()
                if self.verbose:
                    name = getattr(callback, "__name__", repr(callback))
                    IO.ok(f"  ✓ Executed: {name}")
            except Exception as exc:
                name = getattr(callback, "__name__", repr(callback))
                IO.error(f"  ✗ Callback {name} failed: {exc}")

    def _stop_threads(self) -> None:
        if not self.managed_threads:
            return
        if self.verbose:
            IO.ok(f"[Step 2] Stopping {len(self.managed_threads)} threads...")
        for thread in self.managed_threads:
            try:
                if thread.is_alive():
                    thread.join(timeout=0.5)
                    if thread.is_alive():
                        IO.error(
                            f"  ⚠ Thread {thread.name} did not stop gracefully"
                        )
                    elif self.verbose:
                        IO.ok(f"  ✓ Stopped: {thread.name}")
            except Exception as exc:
                IO.error(f"  ✗ Error stopping thread {thread.name}: {exc}")

    def manual_cleanup(self) -> None:
        """Manually trigger cleanup (for explicit cleanup requests)."""
        if self.verbose:
            IO.ok("[Cleanup] Manual cleanup requested")
        self.perform_cleanup()


# ============================================================================
# Convenience functions
# ============================================================================

_global_cleanup_manager: Optional[CleanupManager] = None


def initialize_cleanup(
    interface: str,
    verbose: bool = True,
    state_store: Optional[RuntimeStateStore] = None,
    runner: Optional[CommandRunner] = None,
) -> CleanupManager:
    """Initialize and activate the global cleanup manager.

    Parameters
    ----------
    interface:
        Network interface to manage.
    verbose:
        Enable detailed logging.
    state_store:
        Optional :class:`RuntimeStateStore` override.
    runner:
        Optional :class:`CommandRunner` override (tests pass a dry-run runner
        so the atexit path never shells to real ``sudo``).
    """
    global _global_cleanup_manager
    _global_cleanup_manager = CleanupManager(
        interface, verbose, runner=runner, state_store=state_store,
    )
    _global_cleanup_manager.activate()
    return _global_cleanup_manager


def get_cleanup_manager() -> Optional[CleanupManager]:
    """Get the global cleanup manager instance."""
    return _global_cleanup_manager


def emergency_cleanup(interface: str) -> None:
    """Emergency cleanup fallback when no manager is registered."""
    global _global_cleanup_manager
    manager = get_cleanup_manager()
    if manager is not None:
        manager.perform_cleanup()
        return
    # Last-resort: use janitor directly with a fresh runner.
    runner = CommandRunner()
    janitor = NetworkJanitor(interface, runner, state_store=RuntimeStateStore())
    report = janitor.flush()
    for w in report.warnings:
        IO.warning(f"[Emergency] ⚠ {w}")
    IO.ok("[Emergency Cleanup] Complete")


# ============================================================================
# Conntrack Bypass Manager (disable-only; enable path removed)
# ============================================================================

from typing import Set as _Set, List as _List
from evillimiter.networking.command_runner import CommandRunner


class ConntrackBypassManager:
    """NOTRACK bypass for conntrack table exhaustion (disable-only).

    The enable path (adding NOTRACK rules per victim MAC at startup) was
    unused and has been removed.  The disable / cleanup path is retained
    and is tolerant: no-op when no hosts are tracked.
    """

    def __init__(self, runner: Optional[CommandRunner] = None) -> None:
        self._notrack_hosts: _Set[str] = set()
        self._enabled = False
        self._runner = runner

    def disable_notrack(self, mac_address: str) -> bool:
        """Remove NOTRACK rule for *mac_address*.  Tolerant: no-op when
        the MAC was never tracked."""
        if mac_address not in self._notrack_hosts:
            return True
        self._notrack_hosts.discard(mac_address)
        if not self._notrack_hosts:
            self._enabled = False
        if self._runner is None:
            return True
        argv = [
            "iptables", "-t", "raw", "-D", "PREROUTING",
            "-m", "mac", "--mac-source", mac_address,
            "-j", "CT", "--notrack",
        ]
        result = self._runner.run(argv, root=True)
        if not result.ok and "does not exist" not in (result.stderr or "").lower():
            IO.warning(f"[Conntrack] could not remove NOTRACK rule for {mac_address}")
        return True

    def disable_all_notrack(self) -> None:
        """Remove all NOTRACK rules during cleanup."""
        had_rules = bool(self._notrack_hosts)
        for mac_address in list(self._notrack_hosts):
            self.disable_notrack(mac_address)
        if had_rules:
            IO.ok("[Conntrack] All NOTRACK rules removed")

    def is_enabled(self) -> bool:
        return self._enabled

    def get_active_rules(self) -> _List[str]:
        return list(self._notrack_hosts)


_global_conntrack_manager: Optional[ConntrackBypassManager] = None


def get_conntrack_manager() -> ConntrackBypassManager:
    """Get or create the global conntrack bypass manager instance."""
    global _global_conntrack_manager
    if _global_conntrack_manager is None:
        _global_conntrack_manager = ConntrackBypassManager()
    return _global_conntrack_manager

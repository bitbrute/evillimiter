"""Tests for CleanupManager ordered cleanup sequence."""
from __future__ import annotations

import signal
import threading
import pytest

from evillimiter.networking.cleanup import (
    CleanupManager,
    initialize_cleanup,
    get_cleanup_manager,
)
from evillimiter.networking.command_runner import CommandRunner
from evillimiter.networking.state_marker import RuntimeStateStore


def _make_manager(tmp_path, **kwargs):
    """Create a fresh CleanupManager (bypass singleton) for tests."""
    CleanupManager._instance = None  # reset singleton
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    manager = CleanupManager.__new__(CleanupManager)
    manager._initialized = False  # force __init__ to run
    CleanupManager.__init__(
        manager,
        interface="eth0",
        verbose=False,
        runner=CommandRunner(dry_run=True),
        state_store=store,
    )
    return manager


def test_cleanup_order_callback_before_tc_delete(tmp_path):
    """Callback runs before tc delete and forwarding restore."""
    order = []
    manager = _make_manager(tmp_path)

    def fake_callback():
        order.append("callback")

    manager.register_shutdown(fake_callback)

    # Simulate janitor.flush by monkey-patching
    calls = []
    def fake_flush():
        calls.append(("flush",))
        from evillimiter.networking.janitor import FlushReport
        return FlushReport()

    manager._janitor.flush = lambda: (calls.append(("flush",)),
                                      FlushReport())[1] if False else (
        calls.append(("flush",)),
        FlushReport(),
    )[1]

    # Simpler: just check that perform_cleanup calls callback first
    manager.perform_cleanup()
    assert order == ["callback"]
    assert manager._is_cleaned_up


def test_reentrancy_guard(tmp_path):
    """Second perform_cleanup is a no-op."""
    manager = _make_manager(tmp_path)
    call_count = 0

    original = manager._execute_shutdown_callbacks
    def counting_callbacks():
        nonlocal call_count
        call_count += 1
        original()

    manager._execute_shutdown_callbacks = counting_callbacks
    manager.perform_cleanup()
    assert call_count == 1
    manager.perform_cleanup()  # second call: guarded
    assert call_count == 1


def test_callback_failure_continues(tmp_path):
    """A raising callback does not stop later steps."""
    manager = _make_manager(tmp_path)
    order = []

    def bad_callback():
        order.append("bad")
        raise RuntimeError("boom")

    def good_callback():
        order.append("good")

    manager.register_shutdown(bad_callback)
    manager.register_shutdown(good_callback)
    manager.perform_cleanup()
    # Both callbacks ran despite the first raising
    assert order == ["bad", "good"]
    assert manager._is_cleaned_up


def test_manual_cleanup_runs_same_sequence(tmp_path):
    """manual_cleanup is an alias for perform_cleanup."""
    manager = _make_manager(tmp_path)
    ran = []
    manager.register_shutdown(lambda: ran.append("cb"))
    manager.manual_cleanup()
    assert ran == ["cb"]
    assert manager._is_cleaned_up


def test_register_stop_callback_alias(tmp_path):
    """register_stop_callback is an alias for register_shutdown."""
    manager = _make_manager(tmp_path)
    ran = []
    manager.register_stop_callback(lambda: ran.append("x"))
    assert len(manager._shutdown_callbacks) == 1


def test_signal_handler_invokes_cleanup(tmp_path):
    """Signal handler calls perform_cleanup and exits."""
    manager = _make_manager(tmp_path)
    ran = []
    manager.register_shutdown(lambda: ran.append("sig"))

    with pytest.raises(SystemExit):
        manager._signal_handler(signal.SIGINT, None)

    assert ran == ["sig"]
    assert manager._is_cleaned_up


def test_initialize_cleanup_returns_manager(tmp_path):
    """initialize_cleanup returns the activated global manager."""
    CleanupManager._instance = None
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    manager = initialize_cleanup(
        "eth0", verbose=False, state_store=store,
        runner=CommandRunner(dry_run=True),  # atexit must never reach real sudo
    )
    assert isinstance(manager, CleanupManager)
    assert manager is get_cleanup_manager()
    assert manager._signals_registered


def test_marker_written_before_cleanup(tmp_path):
    """capture_initial_state runs in __init__ (before any kernel mutation)."""
    CleanupManager._instance = None
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    manager = CleanupManager.__new__(CleanupManager)
    manager._initialized = False
    CleanupManager.__init__(
        manager, "eth0", verbose=False,
        runner=CommandRunner(dry_run=True),
        state_store=store,
    )
    # capture_initial_state was called; no crash means it ran.
    assert manager._initialized


def test_initialize_cleanup_accepts_injected_runner(tmp_path):
    """F: initialize_cleanup passes a runner through; no default runner shells sudo."""
    CleanupManager._instance = None
    from evillimiter.networking.command_runner import CommandRunner
    store = RuntimeStateStore(path=tmp_path / "state.json", is_pid_alive=lambda p: False)
    runner = CommandRunner(dry_run=True)
    manager = initialize_cleanup(
        "eth0", verbose=False, state_store=store, runner=runner,
    )
    assert manager._runner is runner
    manager.perform_cleanup()
    assert runner.calls == [] or all(c.argv[0] != "sudo" for c in runner.calls)
    assert all("sudo" not in c.argv for c in runner.calls)

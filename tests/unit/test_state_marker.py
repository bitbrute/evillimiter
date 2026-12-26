"""Tests for RuntimeStateStore and RuntimeOwnership."""
from __future__ import annotations

import json
import os
import stat
import pytest

from evillimiter.networking.state_marker import (
    RuntimeOwnership,
    RuntimeStateStore,
    SCHEMA_VERSION,
)


def _marker(**overrides):
    base = dict(
        schema_version=1,
        pid=12345,
        interface="eth0",
        original_ipv4_forward=1,
        original_ipv6_iface_forward=0,
        owned_tc_handle="10:",
    )
    base.update(overrides)
    return RuntimeOwnership(**base)


def _store(tmp_path, pid_alive=None):
    return RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=pid_alive or (lambda p: p != 99999),
    )


# ============================================================================
# round-trip
# ============================================================================

def test_round_trip(tmp_path):
    store = _store(tmp_path)
    store.save(_marker())
    loaded = store.load()
    assert loaded is not None
    assert loaded.schema_version == 1
    assert loaded.pid == 12345
    assert loaded.interface == "eth0"
    assert loaded.original_ipv4_forward == 1
    assert loaded.original_ipv6_iface_forward == 0
    assert loaded.owned_tc_handle == "10:"


def test_round_trip_none_owned_tc_handle(tmp_path):
    store = _store(tmp_path)
    store.save(_marker(owned_tc_handle=None))
    loaded = store.load()
    assert loaded.owned_tc_handle is None


# ============================================================================
# permissions
# ============================================================================

def test_save_creates_dir_0700_file_0600(tmp_path):
    state_dir = tmp_path / "run" / "evillimiter"
    store = RuntimeStateStore(path=state_dir / "state.json")
    store.save(_marker())
    assert state_dir.exists()
    dir_mode = stat.S_IMODE(os.stat(state_dir).st_mode)
    file_mode = stat.S_IMODE(os.stat(state_dir / "state.json").st_mode)
    assert dir_mode == 0o700
    assert file_mode == 0o600


def test_save_no_temp_leftovers(tmp_path):
    store = _store(tmp_path)
    store.save(_marker())
    entries = list(tmp_path.iterdir())
    assert [e.name for e in entries] == ["state.json"]


# ============================================================================
# corrupt file handling
# ============================================================================

def test_corrupt_json_renamed_and_returns_none(tmp_path):
    store = _store(tmp_path)
    path = tmp_path / "state.json"
    path.write_text("{not valid json", encoding="utf-8")
    loaded = store.load()
    assert loaded is None
    # original gone, corrupt-* present
    assert not path.exists()
    corrupt_files = [f for f in tmp_path.iterdir() if f.name.startswith("state.json.corrupt-")]
    assert len(corrupt_files) == 1


def test_unsupported_schema_renamed(tmp_path):
    store = _store(tmp_path)
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"schema_version": 99, "pid": 1, "interface": "eth0",
                                "original_ipv4_forward": 0, "original_ipv6_iface_forward": 0}),
                     encoding="utf-8")
    loaded = store.load()
    assert loaded is None
    assert not path.exists()


def test_missing_file_returns_none(tmp_path):
    store = _store(tmp_path)
    assert store.load() is None


def test_load_warning_on_corrupt(caplog, tmp_path):
    import logging
    store = _store(tmp_path)
    (tmp_path / "state.json").write_text("garbage", encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        store.load()
    assert any("corrupt" in rec.message for rec in caplog.records)


# ============================================================================
# clear()
# ============================================================================

def test_clear_idempotent(tmp_path):
    store = _store(tmp_path)
    store.save(_marker())
    store.clear()
    assert not (tmp_path / "state.json").exists()
    # Second clear is a no-op, no exception
    store.clear()


def test_clear_when_absent(tmp_path):
    store = _store(tmp_path)
    # No exception
    store.clear()


# ============================================================================
# is_pid_alive
# ============================================================================

def test_is_pid_alive_dead(tmp_path):
    store = RuntimeStateStore(
        path=tmp_path / "x.json",
        is_pid_alive=lambda p: p != 99999,
    )
    assert store.is_pid_alive(12345) is True
    assert store.is_pid_alive(99999) is False


def test_is_pid_alive_live(tmp_path):
    store = RuntimeStateStore(
        path=tmp_path / "x.json",
        is_pid_alive=lambda p: p == 42,
    )
    assert store.is_pid_alive(42) is True
    assert store.is_pid_alive(43) is False


# ============================================================================
# schema_version
# ============================================================================

def test_schema_version_constant():
    assert SCHEMA_VERSION == 1


def test_optional_v6_marker_round_trip(tmp_path):
    """original_ipv6_iface_forward=None is legal: unknown v6, save/load keeps None."""
    import dataclasses
    store = RuntimeStateStore(path=tmp_path / "state.json", is_pid_alive=lambda p: False)
    m = RuntimeOwnership(
        schema_version=1, pid=42, interface="eth0",
        original_ipv4_forward=1, original_ipv6_iface_forward=None,
    )
    store.save(m)
    loaded = store.load()
    assert loaded is not None
    assert loaded.original_ipv6_iface_forward is None
    # legacy int still loads
    store.save(RuntimeOwnership(1, 42, "eth0", 1, 0))
    assert store.load().original_ipv6_iface_forward == 0

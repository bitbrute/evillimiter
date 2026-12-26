import json
import logging
import os
import stat

import pytest

from evillimiter.networking.errors import PolicyApplyError
from evillimiter.networking.policy_model import (
    Direction,
    LimitProfile,
    PolicyKind,
    PolicySpec,
    ScheduleWindow,
)
from evillimiter.networking.policy_store import (
    PolicyStore,
    PolicyStoreData,
    StoredBinding,
    WhitelistEntry,
    default_state_dir,
)
from evillimiter.networking.utils import BitRate

HASH = "a" * 64
MAC = "aa:bb:cc:dd:ee:01"


def _binding(**overrides):
    spec = PolicySpec(
        kind=PolicyKind.LIMIT,
        rate=BitRate(1_500_000),
        profile=LimitProfile.STEALTH,
        expires_at=1_900_000_000.5,
        quota_bytes=5_000_000,
        schedule=ScheduleWindow(frozenset({0, 4}), 540, 1020),
    )
    values = dict(
        mac=MAC,
        dhcp_hash=HASH,
        direction=Direction.BOTH,
        spec=spec,
        created_at=1_800_000_000.0,
        updated_at=1_800_000_100.0,
    )
    values.update(overrides)
    return StoredBinding(**values)


def _data():
    return PolicyStoreData(
        bindings=(
            _binding(),
            _binding(
                mac="aa:bb:cc:dd:ee:02",
                dhcp_hash=None,
                direction=Direction.OUTGOING,
                spec=PolicySpec(PolicyKind.BLOCK),
            ),
        ),
        groups={"kids": frozenset({"aa:bb:cc:dd:ee:02", MAC}), "empty": frozenset()},
        whitelist=(
            WhitelistEntry("mac", MAC),
            WhitelistEntry("ip", "192.168.1.10"),
            WhitelistEntry("fingerprint", HASH),
        ),
    )


def test_round_trip_all_fields(tmp_path):
    store = PolicyStore(tmp_path / "state")
    store.save(_data())
    loaded = store.load()
    assert loaded.bindings == _data().bindings
    assert loaded.groups == _data().groups
    assert loaded.whitelist == _data().whitelist


def test_groups_serialized_sorted(tmp_path):
    store = PolicyStore(tmp_path)
    store.save(_data())
    raw = json.loads((tmp_path / "policy.json").read_text())
    assert list(raw["groups"]) == ["empty", "kids"]
    assert raw["groups"]["kids"] == sorted(raw["groups"]["kids"])
    assert raw["schema_version"] == 1


def test_binding_stores_dhcp_hash_and_never_other_identity(tmp_path):
    store = PolicyStore(tmp_path)
    store.save(PolicyStoreData(bindings=(_binding(),)))
    raw = json.loads((tmp_path / "policy.json").read_text())
    assert set(raw["bindings"][0]) == {
        "mac",
        "dhcp_hash",
        "direction",
        "spec",
        "created_at",
        "updated_at",
    }
    assert raw["bindings"][0]["dhcp_hash"] == HASH


def test_rate_round_trips_as_integer_bits(tmp_path):
    store = PolicyStore(tmp_path)
    store.save(PolicyStoreData(bindings=(_binding(),)))
    raw = json.loads((tmp_path / "policy.json").read_text())
    assert raw["bindings"][0]["spec"]["rate"] == 1_500_000
    assert store.load().bindings[0].spec.rate.rate == 1_500_000


@pytest.mark.parametrize("bad", ["A" * 64, "a" * 63, "g" * 64, "a" * 65, "", 5])
def test_rejects_non_canonical_dhcp_hash(bad):
    with pytest.raises(ValueError):
        _binding(dhcp_hash=bad)


def test_dhcp_hash_none_allowed():
    assert _binding(dhcp_hash=None).dhcp_hash is None


def test_rejects_invalid_whitelist_kind():
    with pytest.raises(ValueError):
        WhitelistEntry("hostname", "router")


@pytest.mark.parametrize("bad", ["A" * 64, "z" * 64, "a" * 10])
def test_rejects_non_canonical_fingerprint(bad):
    with pytest.raises(ValueError):
        WhitelistEntry("fingerprint", bad)


def test_rejects_non_direction_and_non_spec():
    with pytest.raises(ValueError):
        _binding(direction=1)
    with pytest.raises(ValueError):
        _binding(spec="limit")


def test_file_and_dir_modes(tmp_path):
    state = tmp_path / "state"
    store = PolicyStore(state)
    store.save(_data())
    assert stat.S_IMODE(os.stat(state).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(state / "policy.json").st_mode) == 0o600


def test_repeated_save_leaves_no_temp_files(tmp_path):
    store = PolicyStore(tmp_path)
    for _ in range(3):
        store.save(_data())
    assert sorted(p.name for p in tmp_path.iterdir()) == ["policy.json"]


def test_missing_file_loads_empty(tmp_path):
    assert PolicyStore(tmp_path).load() == PolicyStoreData()


def test_corrupt_json_is_renamed_and_loads_empty(tmp_path, caplog):
    (tmp_path / "policy.json").write_text("{not json")
    with caplog.at_level(logging.WARNING):
        data = PolicyStore(tmp_path).load()
    assert data == PolicyStoreData()
    assert not (tmp_path / "policy.json").exists()
    corrupt = [p for p in tmp_path.iterdir() if p.name.startswith("policy.json.corrupt-")]
    assert len(corrupt) == 1
    assert corrupt[0].read_text() == "{not json"
    assert caplog.records


def test_unknown_schema_version_raises_and_leaves_file(tmp_path):
    payload = {"schema_version": 99, "bindings": [], "groups": {}, "whitelist": []}
    raw = json.dumps(payload).encode()
    (tmp_path / "policy.json").write_bytes(raw)
    with pytest.raises(PolicyApplyError):
        PolicyStore(tmp_path).load()
    assert (tmp_path / "policy.json").read_bytes() == raw
    assert not any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


def test_non_utf8_policy_is_quarantined(tmp_path, caplog):
    (tmp_path / "policy.json").write_bytes(b"\xff\xfe{")
    with caplog.at_level(logging.WARNING):
        assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert not (tmp_path / "policy.json").exists()
    assert any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


def test_non_utf8_audit_line_is_skipped(tmp_path):
    store = PolicyStore(tmp_path)
    store.append_audit({"event": "a", "seq": 1})
    with open(tmp_path / "audit.jsonl", "ab") as fh:
        fh.write(b"\xff\xfe\n")
    store.append_audit({"event": "b", "seq": 2})
    assert [e["seq"] for e in store.read_audit(10)] == [1, 2]


@pytest.mark.parametrize(
    "groups, whitelist, bindings",
    [
        ({"kids": "aa:bb"}, [], []),
        ({"kids": [1]}, [], []),
        ({}, {}, []),
        ({}, [], {}),
        ({}, [], "x"),
        ({}, [{"kind": "mac"}], []),
    ],
)
def test_malformed_shape_is_treated_as_corrupt(tmp_path, groups, whitelist, bindings):
    payload = {
        "schema_version": 1,
        "bindings": bindings,
        "groups": groups,
        "whitelist": whitelist,
    }
    (tmp_path / "policy.json").write_text(json.dumps(payload))
    assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


def test_float_rate_is_rejected_as_corrupt(tmp_path):
    binding = {
        "mac": MAC,
        "dhcp_hash": None,
        "direction": 1,
        "spec": {
            "kind": "limit",
            "rate": 1500.5,
            "profile": "shape",
            "expires_at": None,
            "quota_bytes": None,
            "schedule": None,
        },
        "created_at": 1.0,
        "updated_at": 1.0,
    }
    payload = {"schema_version": 1, "bindings": [binding], "groups": {}, "whitelist": []}
    (tmp_path / "policy.json").write_text(json.dumps(payload))
    assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


@pytest.mark.parametrize("bad", ["AA:BB:CC:DD:EE:01", "aa-bb-cc-dd-ee-01", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:0g", "router"])
def test_rejects_non_canonical_mac_whitelist(bad):
    with pytest.raises(ValueError):
        WhitelistEntry("mac", bad)


def test_bad_whitelist_mac_in_file_is_corrupt(tmp_path):
    payload = {
        "schema_version": 1,
        "bindings": [],
        "groups": {},
        "whitelist": [{"kind": "mac", "value": "not-a-mac"}],
    }
    (tmp_path / "policy.json").write_text(json.dumps(payload))
    assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


def test_quarantine_rename_failure_returns_empty(tmp_path, monkeypatch, caplog):
    (tmp_path / "policy.json").write_text("{not json")

    def boom(src, dst):
        raise OSError("denied")

    monkeypatch.setattr(os, "replace", boom)
    with caplog.at_level(logging.WARNING):
        assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert caplog.records


def test_invalid_content_is_treated_as_corrupt(tmp_path):
    payload = {
        "schema_version": 1,
        "bindings": [{"mac": MAC, "dhcp_hash": "XYZ"}],
        "groups": {},
        "whitelist": [],
    }
    (tmp_path / "policy.json").write_text(json.dumps(payload))
    assert PolicyStore(tmp_path).load() == PolicyStoreData()
    assert any(p.name.startswith("policy.json.corrupt-") for p in tmp_path.iterdir())


def test_audit_append_and_read_limit_preserves_order(tmp_path):
    store = PolicyStore(tmp_path)
    for i in range(5):
        store.append_audit({"event": "limit", "seq": i, "rate": "1mbit"})
    events = store.read_audit(3)
    assert [e["seq"] for e in events] == [2, 3, 4]
    assert store.read_audit(100)[0]["seq"] == 0
    assert stat.S_IMODE(os.stat(tmp_path / "audit.jsonl").st_mode) == 0o600


def test_audit_skips_malformed_lines(tmp_path):
    store = PolicyStore(tmp_path)
    store.append_audit({"event": "a", "seq": 1})
    with open(tmp_path / "audit.jsonl", "a") as fh:
        fh.write("{broken\n")
        fh.write("[1, 2]\n")
        fh.write("\n")
    store.append_audit({"event": "b", "seq": 2})
    assert [e["seq"] for e in store.read_audit(10)] == [1, 2]


def test_audit_read_missing_file_is_empty(tmp_path):
    assert PolicyStore(tmp_path).read_audit(10) == []


def test_audit_contains_no_secrets(tmp_path):
    store = PolicyStore(tmp_path)
    store.append_audit({"event": "limit", "mac": MAC, "rate": "1mbit", "direction": "both"})
    text = (tmp_path / "audit.jsonl").read_text()
    assert "1mbit" in text
    assert "password" not in text.lower()
    assert "secret" not in text.lower()
    assert "token" not in text.lower()


def test_store_save_has_no_secret_fields(tmp_path):
    store = PolicyStore(tmp_path)
    store.save(_data())
    text = (tmp_path / "policy.json").read_text().lower()
    for word in ("password", "secret", "token", "key"):
        assert word not in text


def test_default_state_dir_uses_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert default_state_dir() == tmp_path / "evillimiter"


def test_default_state_dir_fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert default_state_dir() == tmp_path / ".local" / "state" / "evillimiter"

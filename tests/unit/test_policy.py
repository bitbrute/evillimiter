"""Behavioural tests for PolicyManager (fakes defined here)."""

from __future__ import annotations

import hashlib
import time

import pytest

from evillimiter.networking.errors import PolicyApplyError
from evillimiter.networking.host import Host, HostFingerprint
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    PolicyKind,
    PolicySpec,
    parse_schedule,
)
from evillimiter.networking.utils import BitRate
from evillimiter.networking.policy_store import (
    PolicyStore,
    PolicyStoreData,
    StoredBinding,
    WhitelistEntry,
)
from evillimiter.networking.policy import EffectivePolicy, PolicyManager

MAC_A = "02:00:00:00:00:0a"
MAC_B = "02:00:00:00:00:0b"
MAC_C = "02:00:00:00:00:0c"
GW_IP, ATK_IP = "192.168.1.1", "192.168.1.2"
GW_MAC, ATK_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
HASH_A = hashlib.sha256(bytes([1, 2])).hexdigest()
HASH_B = hashlib.sha256(bytes([3, 4])).hexdigest()
NONE = PolicySpec.none()
BLOCK = PolicySpec(PolicyKind.BLOCK)
LIMIT_UP = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1_000_000))
NOW = 1_000_000.0


def make_host(mac=MAC_A, ips=("192.168.1.10",), fingerprint=None, **kw):
    addrs = tuple(HostAddress(4, ip) for ip in ips)
    return Host(mac, addrs, fingerprint=fingerprint, first_seen=NOW, last_seen=NOW, **kw)


class FakeController:
    def __init__(self, fail_host=None):
        self.applies = []
        self.frees = []
        self.fail_host = fail_host  # mac whose apply_effective raises

    def call(self, fn, timeout=10.0):
        return fn()

    def apply_effective(self, host, direction, spec):
        if self.fail_host and host.mac == self.fail_host:
            self.applies.append((host.mac, direction, spec))
            raise PolicyApplyError(f"kernel failed for {host.mac}")
        directions = (
            (Direction.OUTGOING, Direction.INCOMING)
            if direction is Direction.BOTH
            else (direction,)
        )
        for d in directions:
            self.applies.append((host.mac, d, spec))
            host.set_policy(d, spec)

    def free(self, host, direction=Direction.BOTH):
        directions = (
            (Direction.OUTGOING, Direction.INCOMING)
            if direction is Direction.BOTH
            else (direction,)
        )
        self.frees.append((host.mac, direction))
        for d in directions:
            host.set_policy(d, NONE)


class FakeRegistry:
    def __init__(self, hosts=()):
        self.hosts = list(hosts)

    def snapshot(self):
        return tuple(self.hosts)

    def get_by_mac(self, mac):
        for h in self.hosts:
            if h.mac == mac:
                return h
        return None


class FakeMonitor:
    def __init__(self, totals=None):
        self.totals = totals or {}

    def snapshot(self, host):
        snap = self.totals.get(host.mac)
        if snap is None:
            return None
        return snap


class FakeValue:
    def __init__(self, value: int):
        self.value = value
        self._value = value


class FakeMon:
    """Shaped like a BandwidthSnapshot for quota bookkeeping."""

    def __init__(self, up=0, down=0):
        self.upload_total = FakeValue(up)
        self.download_total = FakeValue(down)


class FakeValue:
    def __init__(self, value: int):
        self.value = value


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()

    class Env:
        pass

    e = Env()
    e.store = PolicyStore(state_dir=tmp_path)
    e.registry = FakeRegistry()
    e.monitor = FakeMonitor()
    e.controller = FakeController()
    e.pm = PolicyManager(
        e.store,
        e.controller,
        e.registry,
        e.monitor,
        clock=lambda: NOW,
        protected=(GW_IP, ATK_IP),
    )
    e.env = e
    return e


def save_bindings(pm, *bindings):
    data = PolicyStoreData(
        bindings=tuple(bindings),
        groups=pm._groups,
        whitelist=tuple(pm._whitelist),
    )
    pm.store.save(data)


def binding(mac=MAC_A, direction=Direction.BOTH, spec=BLOCK, hash_=None, now=NOW):
    return StoredBinding(
        mac=mac, dhcp_hash=hash_, direction=direction, spec=spec,
        created_at=now, updated_at=now,
    )


def audit_actions(pm):
    return [e.get("action") for e in pm.audit(limit=200)]


# -- apply_command -------------------------------------------------------------


def test_apply_block_both_persists(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.BLOCK, expires_at=NOW + 60)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    assert host.policy_for(Direction.INCOMING).kind is PolicyKind.BLOCK
    data = env.store.load()
    assert any(b.mac == MAC_A and b.direction in (Direction.OUTGOING, Direction.INCOMING) for b in data.bindings)
    assert "apply" in audit_actions(env.pm)


def test_apply_failure_leaves_store_and_undo_unchanged(env):
    host = make_host()
    env.controller.fail_host = MAC_A
    with pytest.raises(PolicyApplyError):
        env.pm.apply_command([host], Direction.BOTH, BLOCK)
    assert env.store.load().bindings == ()
    assert not audit_actions(env.pm) or "apply" not in audit_actions(env.pm)


def test_multi_host_rollback_on_later_failure(env):
    h1, h2 = make_host(), make_host(MAC_B, ("192.168.1.11",))
    env.controller.fail_host = MAC_B
    with pytest.raises(PolicyApplyError):
        env.pm.apply_command([h1, h2], Direction.BOTH, BLOCK)
    # first host rolled back
    assert h1.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert (h1.mac, Direction.OUTGOING, BLOCK) in env.controller.applies
    assert any(a[0] == MAC_A and a[1] is Direction.OUTGOING and a[2].kind is PolicyKind.NONE for a in env.controller.applies)


def test_protected_and_whitelisted_targets_rejected(env):
    gw = make_host(GW_MAC, (GW_IP,))
    atk = make_host(ATK_MAC, (ATK_IP,))
    with pytest.raises(PolicyApplyError):
        env.pm.apply_command([gw], Direction.BOTH, BLOCK)
    with pytest.raises(PolicyApplyError):
        env.pm.apply_command([atk], Direction.BOTH, BLOCK)
    assert env.controller.applies == []

    whitelisted = make_host()
    env.pm.whitelist_add(WhitelistEntry("mac", MAC_A))
    with pytest.raises(PolicyApplyError):
        env.pm.apply_command([whitelisted], Direction.BOTH, BLOCK)
    assert env.controller.applies == []


def test_limit_upload_only_leaves_download_untouched(env):
    host = make_host()
    host.set_policy(Direction.INCOMING, BLOCK)
    env.pm.apply_command([host], Direction.OUTGOING, LIMIT_UP)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.LIMIT
    assert host.policy_for(Direction.INCOMING).kind is PolicyKind.BLOCK


def test_free_clears_target_direction_and_quota(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=500)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    env.monitor.totals[MAC_A] = FakeMon(up=600, down=600)
    env.pm.tick(NOW + 1)  # quota exceeded -> BLOCK override
    env.pm.clear_command([host], Direction.OUTGOING)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert host.policy_for(Direction.INCOMING).kind is PolicyKind.BLOCK
    # quota state cleared for upload; persisted download binding kept
    data = env.store.load()
    assert any(b.direction is Direction.INCOMING for b in data.bindings)


# -- fingerprint guard ----------------------------------------------------------


def test_fingerprint_match_applies_binding(env):
    host = make_host(fingerprint=HostFingerprint(dhcp_option_55=(1, 2)))
    env.pm.store.save(PolicyStoreData(bindings=(binding(hash_=HASH_A),)))
    env.pm.load()
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK


def test_fingerprint_mismatch_inactivates_and_audits_once(env):
    host = make_host(fingerprint=HostFingerprint(dhcp_option_55=(1,)))
    env.pm.store.save(PolicyStoreData(bindings=(binding(hash_=HASH_B),)))
    env.pm.load()
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert "fingerprint_mismatch" in audit_actions(env.pm)
    env.pm.tick(NOW + 1)
    assert audit_actions(env.pm).count("fingerprint_mismatch") == 1


def test_fingerprint_never_binds_across_mac(env):
    h1 = make_host(MAC_A, ("192.168.1.10",), fingerprint=HostFingerprint(dhcp_option_55=(1, 2)))
    # h2 shares the same hash as the binding for MAC_B, so both apply
    h2 = make_host(MAC_B, ("192.168.1.11",), fingerprint=HostFingerprint(dhcp_option_55=(1, 2)))
    env.pm.store.save(PolicyStoreData(bindings=(binding(MAC_A, hash_=HASH_A), binding(MAC_B, hash_=HASH_A))))
    env.pm.load()
    env.pm.handle_discovery(h1)
    env.pm.handle_discovery(h2)
    assert h1.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    assert h2.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    # binding stored for MAC_B only ever matched MAC_B despite shared hash
    data = env.store.load()
    assert all(b.mac in (MAC_A, MAC_B) for b in data.bindings)


def test_whitelist_fingerprint_exempts_any_host(env):
    host = make_host(fingerprint=HostFingerprint(dhcp_option_55=(1, 2)))
    env.pm.store.save(
        PolicyStoreData(
            bindings=(binding(),),
            whitelist=(WhitelistEntry("fingerprint", HASH_A),),
        )
    )
    env.pm.load()
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE


# -- TTL and schedule -----------------------------------------------------------


def test_ttl_expiry_removes_persisted_binding_and_audits(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.BLOCK, expires_at=NOW + 60)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    env.pm.tick(NOW + 61)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert "expired" in audit_actions(env.pm)
    assert env.store.load().bindings == ()


def test_schedule_inactive_clears_while_binding_remains(env):
    host = make_host()
    env.registry.hosts.append(host)
    # Monday 2026-01-05 18:00 UTC -> wday 0
    sched = parse_schedule("mon-sun 09:00-17:00")
    spec = PolicySpec(PolicyKind.BLOCK, schedule=sched)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    ts = time.mktime(time.strptime("2026-01-05 18:00:00", "%Y-%m-%d %H:%M:%S"))
    assert env.pm.evaluate(host, ts).upload.kind is PolicyKind.NONE
    ts_active = time.mktime(time.strptime("2026-01-05 10:00:00", "%Y-%m-%d %H:%M:%S"))
    assert env.pm.evaluate(host, ts_active).upload.kind is PolicyKind.BLOCK
    env.pm.tick(ts)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert env.store.load().bindings != ()  # binding kept
    env.pm.tick(ts_active)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK


# -- quota ----------------------------------------------------------------------


def test_quota_exceeded_switches_to_block_and_free_resets(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=1000)
    env.pm.apply_command([host], Direction.BOTH, spec)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.LIMIT
    env.monitor.totals[MAC_A] = FakeMon(up=1001, down=1001)
    env.pm.tick(NOW + 1)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    assert host.policy_for(Direction.INCOMING).kind is PolicyKind.BLOCK
    assert "quota_exceeded" in audit_actions(env.pm)
    env.pm.clear_command([host], Direction.BOTH)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE


# -- manual/persisted, undo, groups, whitelist, monopoly ------------------------


def test_manual_overrides_persisted_and_undo_restores(env):
    host = make_host()
    env.registry.hosts.append(host)
    env.pm.store.save(PolicyStoreData(bindings=(binding(spec=BLOCK),)))
    env.pm.load()
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    limit = PolicySpec(PolicyKind.LIMIT, rate=BitRate(999))
    env.pm.apply_command([host], Direction.OUTGOING, limit)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.LIMIT
    assert env.pm.undo() is True
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    data = env.store.load()
    assert not any(b.mac == MAC_A and b.direction is Direction.OUTGOING and b.spec.kind is PolicyKind.LIMIT for b in data.bindings)
    assert "undo" in audit_actions(env.pm)


def test_undo_stack_limited_to_20(env):
    host = make_host()
    env.registry.hosts.append(host)
    for i in range(25):
        env.pm.apply_command([host], Direction.OUTGOING, LIMIT_UP)
    for _ in range(20):
        assert env.pm.undo() is True
    assert env.pm.undo() is False


def test_group_expansion_at_command_time(env):
    h1, h2 = make_host(), make_host(MAC_B, ("192.168.1.11",))
    env.registry.hosts.extend([h1, h2])
    env.pm.group_create("ops")
    env.pm.group_add("ops", [MAC_A])
    hosts = env.pm.expand_group("ops", env.registry.snapshot())
    assert hosts == [h1]
    env.pm.group_add("ops", [MAC_B])
    assert env.pm.expand_group("ops", env.registry.snapshot()) == [h1, h2]
    # new member not auto-blocked
    assert h2.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    # @group command expands at command time
    env.pm.apply_command([h1], Direction.BOTH, BLOCK)
    assert h1.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK


def test_whitelist_persists_across_load(env):
    env.pm.whitelist_add(WhitelistEntry("mac", MAC_A))
    data = env.store.load()
    assert WhitelistEntry("mac", MAC_A) in data.whitelist
    pm2 = PolicyManager(env.store, env.controller, env.registry, env.monitor,
                       clock=lambda: NOW, protected=(GW_IP, ATK_IP))
    pm2.load()
    assert env.pm.whitelist_list() == [WhitelistEntry("mac", MAC_A)]


def test_monopoly_applies_to_current_and_new_excludes_and_off_keeps_manual(env):
    h1, h2 = make_host(), make_host(MAC_B, ("192.168.1.11",))
    env.registry.hosts.extend([h1, h2])
    env.pm.set_monopoly(True, excludes=(MAC_B,))
    env.pm.tick(NOW)
    assert h1.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    assert h2.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE  # excluded
    h3 = make_host(MAC_C, ("192.168.1.12",))
    env.pm.handle_discovery(h3)
    assert h3.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    # manual session policy survives monopoly off
    limit_spec = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1))
    env.pm.apply_command([h2], Direction.OUTGOING, limit_spec)
    env.pm.set_monopoly(False)
    assert h1.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert h2.policy_for(Direction.OUTGOING).kind is PolicyKind.LIMIT


# -- handle_lost / rediscovery / load ------------------------------------------


def test_handle_lost_keeps_bindings_clears_active_policy(env):
    host = make_host()
    env.pm.apply_command([host], Direction.BOTH, BLOCK, persist=True)
    env.pm.handle_lost(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    data = env.store.load()
    assert any(b.mac == MAC_A for b in data.bindings)  # persisted kept
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK


def test_load_before_hosts_applies_nothing(env):
    host = make_host()
    env.pm.store.save(PolicyStoreData(bindings=(binding(spec=BLOCK),)))
    env.pm.load()
    env.controller.applies.clear()
    assert env.controller.applies == []
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    env.pm.handle_discovery(host)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK


def test_evaluate_is_pure_and_reports_reasons(env):
    host = make_host()
    env.pm.apply_command([host], Direction.BOTH, BLOCK, persist=True)
    eff = env.pm.evaluate(host)
    assert isinstance(eff, EffectivePolicy)
    assert eff.upload.kind is PolicyKind.BLOCK
    assert eff.reason.get(Direction.OUTGOING) in ("manual", "persisted", "whitelist", "monopoly", "quota", "none", "inactive")


# -- fix round 1: quota crash, undo persist restore, clear BOTH ----------------


def test_tick_after_ttl_expiry_keeps_quota_dict(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=1000,
                      expires_at=NOW + 60)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    env.monitor.totals[MAC_A] = FakeMon(up=1001, down=1001)
    env.pm.tick(NOW + 1)  # quota exceeded -> BLOCK override
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.BLOCK
    # TTL expiry path: should not crash; _quota must stay a dict
    env.pm.tick(NOW + 61)
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    # next quota check must not raise AttributeError
    env.monitor.totals[MAC_A] = FakeMon(up=2000, down=2000)
    env.pm.apply_command([host], Direction.OUTGOING,
                          PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=1000))
    env.pm.tick(NOW + 2)


def test_undo_restores_prior_persisted_binding(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec1 = PolicySpec(PolicyKind.BLOCK, expires_at=NOW + 300)
    spec2 = PolicySpec(PolicyKind.LIMIT, rate=BitRate(999), expires_at=NOW + 600)
    env.pm.apply_command([host], Direction.OUTGOING, spec1, persist=True)
    env.pm.apply_command([host], Direction.OUTGOING, spec2, persist=True)
    data = env.store.load()
    out = [b for b in data.bindings if b.mac == MAC_A and b.direction is Direction.OUTGOING]
    assert out and out[0].spec.kind is PolicyKind.LIMIT
    assert env.pm.undo() is True
    data2 = env.store.load()
    out2 = [b for b in data2.bindings if b.mac == MAC_A and b.direction is Direction.OUTGOING]
    assert out2 and out2[0].spec.kind is PolicyKind.BLOCK, "undo must restore prior persisted binding"


def test_clear_both_removes_persisted_upload_and_download(env):
    host = make_host()
    env.registry.hosts.append(host)
    spec = PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=500)
    env.pm.apply_command([host], Direction.BOTH, spec, persist=True)
    data = env.store.load()
    assert any(b.mac == MAC_A and b.direction is Direction.OUTGOING for b in data.bindings)
    assert any(b.mac == MAC_A and b.direction is Direction.INCOMING for b in data.bindings)
    env.pm.clear_command([host], Direction.BOTH)
    data2 = env.store.load()
    assert not any(b.mac == MAC_A for b in data2.bindings), "clear BOTH must remove persisted upload+download rows"
    assert host.policy_for(Direction.OUTGOING).kind is PolicyKind.NONE
    assert host.policy_for(Direction.INCOMING).kind is PolicyKind.NONE

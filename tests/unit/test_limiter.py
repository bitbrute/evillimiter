"""Transactional directional Limiter: firewall membership + tc shaping per host/direction."""

from __future__ import annotations

import pytest

from evillimiter.networking.errors import CommandResult, PolicyApplyError
from evillimiter.networking.firewall import (
    FirewallBackend,
    FirewallPreflight,
    FirewallSetNames,
    IpSetFirewallBackend,
)
from evillimiter.networking.host import Host
from evillimiter.networking.limit import AppliedPolicy, HostKernelState, Limiter
from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    LimitProfile,
    PolicyKind,
    PolicySpec,
)
from evillimiter.networking.utils import BitRate
from tests.fakes import FakeCommandRunner

IFACE = "eth0"
NAMES = FirewallSetNames()
BLOCK = PolicySpec(PolicyKind.BLOCK)
RATE = BitRate(1_000_000)
LIMIT = PolicySpec(PolicyKind.LIMIT, rate=RATE)


def v4(text: str) -> HostAddress:
    return HostAddress(4, text)


def v6(text: str) -> HostAddress:
    return HostAddress(6, text)


def host(index: int, *addresses: HostAddress) -> Host:
    return Host(f"aa:bb:cc:dd:ee:{index:02x}", addresses)


class FakeFirewall(FirewallBackend):
    """Records membership batches; set names match the real owned names."""

    def __init__(self) -> None:
        self.batches: list[list] = []
        self.fail = False
        self.ensure_calls = 0
        self.rules_removed = 0
        self.sets_destroyed = 0
        self._sets = {
            ("out", 4): NAMES.out4,
            ("in", 4): NAMES.in4,
            ("out", 6): NAMES.out6,
            ("in", 6): NAMES.in6,
        }

    def preflight(self) -> FirewallPreflight:
        return FirewallPreflight(missing=(), ipset_ok=True, ipv6_ok=True)

    def set_name(self, direction, family: int) -> str:
        side = "out" if Direction(direction) == Direction.OUTGOING else "in"
        return self._sets[(side, family)]

    def ensure_rules(self) -> None:
        self.ensure_calls += 1

    def apply_membership(self, changes) -> None:
        if self.fail:
            raise PolicyApplyError("ipset update failed (rolled back)")
        if changes:
            self.batches.append(list(changes))

    def snapshot(self, sets):
        return {}

    def restore_snapshot(self, snapshot) -> None:
        return None

    def remove_owned_rules(self) -> None:
        self.rules_removed += 1

    def destroy_owned_sets(self) -> None:
        self.sets_destroyed += 1

    def list_owned_rules(self):
        return ()


class FakeTc:
    def __init__(self) -> None:
        self.added: list[tuple] = []
        self.removed: list[tuple] = []
        self.in_use: set[int] = set()
        self.fail_add = lambda limit_id, addresses, direction: False
        self.fail_remove = False
        self.ensure_calls = 0
        self.root_cleaned = False

    def ensure_root(self) -> None:
        self.ensure_calls += 1

    def cleanup_owned(self) -> None:
        self.root_cleaned = True

    def allocate_id(self) -> int:
        for candidate in range(1, 1000):
            if candidate != 30 and candidate not in self.in_use:
                self.in_use.add(candidate)
                return candidate
        raise PolicyApplyError("tc limit id pool exhausted")

    def release_id(self, limit_id: int) -> None:
        self.in_use.discard(limit_id)

    def add_shape(self, limit_id, addresses, direction, rate, profile) -> None:
        if self.fail_add(limit_id, addresses, direction):
            raise PolicyApplyError("tc/iptables step failed")
        self.added.append((limit_id, tuple(a.address for a in addresses), direction, rate.rate, profile))

    def remove_shape(self, limit_id, addresses, direction, profile) -> None:
        if self.fail_remove:
            raise RuntimeError("tc delete timed out after argv 2 of 4")
        self.removed.append((limit_id, tuple(a.address for a in addresses), direction))
        self.release_id(limit_id)


@pytest.fixture
def fw() -> FakeFirewall:
    return FakeFirewall()


@pytest.fixture
def tc() -> FakeTc:
    return FakeTc()


@pytest.fixture
def limiter(fw, tc) -> Limiter:
    return Limiter(IFACE, FakeCommandRunner(), firewall=fw, tc=tc)


def changed_set(fw: FakeFirewall) -> set[tuple[str, str, bool]]:
    return {(c.set_name, c.address, c.add) for batch in fw.batches for c in batch}


# -- block membership --------------------------------------------------------

def test_block_outgoing_adds_all_family_addresses_to_out_sets(limiter, fw):
    h = host(1, v4("10.0.0.2"), v6("fd00::2"))
    limiter.apply(h, Direction.OUTGOING, BLOCK)
    assert changed_set(fw) == {
        (NAMES.out4, "10.0.0.2", True),
        (NAMES.out6, "fd00::2", True),
    }


def test_block_incoming_adds_to_in_sets(limiter, fw):
    h = host(1, v4("10.0.0.2"), v6("fd00::2"))
    limiter.apply(h, Direction.INCOMING, BLOCK)
    assert changed_set(fw) == {
        (NAMES.in4, "10.0.0.2", True),
        (NAMES.in6, "fd00::2", True),
    }


def test_block_both_adds_to_all_four_sets(limiter, fw):
    h = host(1, v4("10.0.0.2"), v6("fd00::2"))
    limiter.apply(h, Direction.BOTH, BLOCK)
    assert len(fw.batches) == 1
    assert changed_set(fw) == {
        (NAMES.out4, "10.0.0.2", True),
        (NAMES.out6, "fd00::2", True),
        (NAMES.in4, "10.0.0.2", True),
        (NAMES.in6, "fd00::2", True),
    }


def test_real_ipset_backend_sends_one_restore_for_all_sets():
    runner = FakeCommandRunner()
    firewall = IpSetFirewallBackend(runner, which=lambda b: f"/usr/sbin/{b}")
    limiter = Limiter(IFACE, runner, firewall=firewall, tc=FakeTc())
    limiter.apply(host(1, v4("10.0.0.2"), v6("fd00::2")), Direction.BOTH, BLOCK)
    restores = [c for c in runner.calls if c.argv[:2] == ("ipset", "restore")]
    assert len(restores) == 1
    text = restores[0].input_text
    for line in (
        f"add {NAMES.out4} 10.0.0.2",
        f"add {NAMES.in4} 10.0.0.2",
        f"add {NAMES.out6} fd00::2",
        f"add {NAMES.in6} fd00::2",
    ):
        assert line in text


# -- limit shaping and independence ------------------------------------------

def test_limit_outgoing_clears_block_membership_and_shapes(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, BLOCK)
    fw.batches.clear()
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    assert (NAMES.out4, "10.0.0.2", False) in changed_set(fw)
    assert all(not add for _, _, add in changed_set(fw))
    assert len(tc.added) == 1
    limit_id, addrs, direction, rate, profile = tc.added[0]
    assert limit_id != 30 and 1 <= limit_id <= 999
    assert addrs == ("10.0.0.2",) and direction == Direction.OUTGOING
    state = limiter.state(h)
    assert state.upload.kind is PolicyKind.LIMIT
    assert state.upload.limit_id == limit_id
    assert state.upload.rate.rate == RATE.rate
    assert state.upload.addresses == frozenset({v4("10.0.0.2")})


def test_limit_upload_and_block_download_are_independent(limiter, fw):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    limiter.apply(h, Direction.INCOMING, BLOCK)
    state = limiter.state(h)
    assert state.upload.kind is PolicyKind.LIMIT
    assert state.download.kind is PolicyKind.BLOCK
    assert (NAMES.in4, "10.0.0.2", True) in changed_set(fw)


def test_limit_ids_are_unique_and_never_30():
    runner = FakeCommandRunner()
    from evillimiter.networking.traffic_control import TcController

    limiter = Limiter(IFACE, runner, firewall=FakeFirewall(), tc=TcController(IFACE, runner))
    hosts = [host(i, v4(f"10.0.1.{i}")) for i in range(1, 36)]
    limiter.apply_many(hosts, Direction.OUTGOING, LIMIT)
    ids = [limiter.state(h).upload.limit_id for h in hosts]
    assert len(set(ids)) == len(ids)
    assert 30 not in ids
    assert all(1 <= i <= 999 for i in ids)


# -- transactional behaviour -------------------------------------------------

def test_tc_failure_raises_and_leaves_state_unchanged(limiter, fw, tc):
    hosts = [host(i, v4(f"10.0.0.{i}")) for i in range(1, 11)]
    tc.fail_add = lambda limit_id, addresses, direction: any(a.address == "10.0.0.3" for a in addresses)
    with pytest.raises(PolicyApplyError):
        limiter.apply_many(hosts, Direction.OUTGOING, LIMIT)
    for h in hosts:
        assert limiter.state(h) == HostKernelState()
    assert fw.batches == []
    assert sorted(r[0] for r in tc.removed) == [1, 2]
    assert tc.in_use == set()


def test_firewall_failure_rolls_back_and_keeps_state(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    before = limiter.state(h)
    fw.fail = True
    with pytest.raises(PolicyApplyError):
        limiter.apply(h, Direction.BOTH, BLOCK)
    assert limiter.state(h) == before
    assert tc.removed == []
    assert fw.batches == []


def test_apply_many_uses_one_membership_batch_for_ten_hosts(limiter, fw):
    hosts = [host(i, v4(f"10.0.0.{i}")) for i in range(1, 11)]
    limiter.apply_many(hosts, Direction.OUTGOING, BLOCK)
    assert len(fw.batches) == 1
    assert len(fw.batches[0]) == 10
    assert all(c.set_name == NAMES.out4 and c.add for c in fw.batches[0])


# -- shared addresses and refcount -------------------------------------------

def test_shared_ip_removed_only_when_last_reference_clears(limiter, fw):
    a = host(1, v4("10.0.0.9"))
    b = host(2, v4("10.0.0.9"))
    limiter.apply(a, Direction.OUTGOING, BLOCK)
    limiter.apply(b, Direction.OUTGOING, BLOCK)
    fw.batches.clear()
    limiter.clear(a, Direction.OUTGOING)
    assert fw.batches == []
    limiter.clear(b, Direction.OUTGOING)
    assert changed_set(fw) == {(NAMES.out4, "10.0.0.9", False)}


def test_address_reassignment_removes_old_member_after_refcount_zero(limiter, fw):
    a = host(1, v4("10.0.0.9"))
    b = host(2, v4("10.0.0.9"))
    limiter.apply(a, Direction.OUTGOING, BLOCK)
    limiter.apply(b, Direction.OUTGOING, BLOCK)
    fw.batches.clear()
    limiter.refresh_addresses(a, [v4("10.0.0.9")], [v4("10.0.0.7")])
    assert changed_set(fw) == {(NAMES.out4, "10.0.0.7", True)}
    fw.batches.clear()
    limiter.refresh_addresses(b, [v4("10.0.0.9")], [v4("10.0.0.8")])
    assert changed_set(fw) == {
        (NAMES.out4, "10.0.0.8", True),
        (NAMES.out4, "10.0.0.9", False),
    }


def test_refresh_failed_add_keeps_old_state(limiter, fw):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, BLOCK)
    fw.fail = True
    with pytest.raises(PolicyApplyError):
        limiter.refresh_addresses(h, [v4("10.0.0.2")], [v4("10.0.0.5")])
    assert limiter.state(h).upload.addresses == frozenset({v4("10.0.0.2")})


def test_refresh_replaces_addresses_and_keeps_kind_and_rate(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    old_id = limiter.state(h).upload.limit_id
    limiter.refresh_addresses(h, [v4("10.0.0.2")], [v4("10.0.0.9")])
    state = limiter.state(h)
    assert state.upload.kind is PolicyKind.LIMIT
    assert state.upload.rate.rate == RATE.rate
    assert state.upload.addresses == frozenset({v4("10.0.0.9")})
    assert state.upload.limit_id != old_id
    assert tc.added[-1][1] == ("10.0.0.9",)
    assert tc.removed[-1][0] == old_id


# -- clear -------------------------------------------------------------------

def test_clear_outgoing_keeps_download(limiter):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, BLOCK)
    limiter.apply(h, Direction.INCOMING, LIMIT)
    limiter.clear(h, Direction.OUTGOING)
    state = limiter.state(h)
    assert state.upload is None
    assert state.download.kind is PolicyKind.LIMIT


def test_clear_both_clears_both(limiter):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, BLOCK)
    limiter.apply(h, Direction.INCOMING, LIMIT)
    limiter.clear(h, Direction.BOTH)
    assert limiter.state(h) == HostKernelState()


def test_clear_unconfigured_host_is_noop(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.clear(h, Direction.BOTH)
    assert fw.batches == []
    assert tc.removed == []
    assert limiter.state(h) == HostKernelState()


# -- cleanup -----------------------------------------------------------------

def test_cleanup_removes_shapes_rules_and_sets(limiter, fw, tc):
    limited = host(1, v4("10.0.0.2"))
    blocked = host(2, v4("10.0.0.3"))
    limiter.apply(limited, Direction.OUTGOING, LIMIT)
    limiter.apply(blocked, Direction.INCOMING, BLOCK)
    limiter.cleanup()
    assert [r[0] for r in tc.removed] == [1]
    assert fw.rules_removed == 1
    assert fw.sets_destroyed == 1
    assert limiter.state(limited) == HostKernelState()
    assert limiter.state(blocked) == HostKernelState()
    assert tc.root_cleaned is True


# -- fix round 1: mixed directions, partial removal, duplicate edits ---------

def test_mixed_direction_limit_then_block_does_not_readd_upload_shape(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    upload_id = limiter.state(h).upload.limit_id
    limiter.apply(h, Direction.INCOMING, BLOCK)
    assert len(tc.added) == 1
    assert tc.removed == []
    assert tc.in_use == {upload_id}
    assert limiter.state(h).upload.limit_id == upload_id


def test_mixed_direction_both_limited_then_clear_one_releases_only_that_shape(limiter, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    limiter.apply(h, Direction.INCOMING, LIMIT)
    assert len(tc.added) == 2
    up = limiter.state(h).upload.limit_id
    down = limiter.state(h).download.limit_id
    assert up != down
    limiter.clear(h, Direction.OUTGOING)
    assert [r[0] for r in tc.removed] == [up]
    assert tc.in_use == {down}
    assert limiter.state(h).download.limit_id == down


def test_partial_remove_raises_state_unknown_and_keeps_state(limiter, tc):
    h = host(1, v4("10.0.0.2"))
    limiter.apply(h, Direction.OUTGOING, LIMIT)
    before = limiter.state(h)
    tc.fail_remove = True
    with pytest.raises(PolicyApplyError, match="^state unknown: removing replaced limit failed"):
        limiter.clear(h, Direction.OUTGOING)
    assert limiter.state(h) == before


def test_duplicate_host_in_batch_rejected_before_any_command(limiter, fw, tc):
    h = host(1, v4("10.0.0.2"))
    with pytest.raises(ValueError, match="duplicate"):
        limiter.apply_many([h, h], Direction.OUTGOING, LIMIT)
    assert tc.added == []
    assert fw.batches == []
    assert limiter.state(h) == HostKernelState()

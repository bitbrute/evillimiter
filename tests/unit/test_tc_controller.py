"""TcController: ownership probe, reserved default class, argv order, rollback."""

from __future__ import annotations

import json

import pytest

from evillimiter.networking.errors import CommandResult, PolicyApplyError
from evillimiter.networking.policy_model import Direction, HostAddress, LimitProfile
from evillimiter.networking.traffic_control import RootState, TcController
from evillimiter.networking.utils import BitRate
from tests.fakes import FakeCommandRunner

IFACE = "eth0"
OK = CommandResult(0, "", "")
FAIL = CommandResult(2, "", "RTNETLINK answers: boom")
V4 = HostAddress(4, "10.0.0.5")
V6 = HostAddress(6, "fd00::5")


class ScriptedRunner(FakeCommandRunner):
    """Answers read-only probes from a table; everything else is recorded OK."""

    def __init__(self, answers=None, fail_argv=None):
        super().__init__()
        self.answers = answers or {}
        self.fail_argv = fail_argv  # predicate on argv tuple -> bool

    def run(self, argv, *, root=True, input_text=None, timeout=10.0, check=False):
        key = tuple(argv)
        self.calls.append(_call(key))
        if self.fail_argv and self.fail_argv(key):
            return FAIL
        for prefix, result in self.answers.items():
            if key[: len(prefix)] == prefix:
                return result
        return OK


def _call(argv):
    from evillimiter.networking.command_runner import RecordedCall

    return RecordedCall(argv=argv, root=True, input_text=None)


def _argvs(runner):
    return [c.argv for c in runner.calls]


def _qdisc_json(*entries):
    return CommandResult(0, json.dumps(list(entries)), "")


PROBE = ("tc", "-j", "qdisc", "show", "dev", IFACE)
CLASS_SHOW = ("tc", "-j", "class", "show", "dev", IFACE)


# --- pure helpers -----------------------------------------------------------


@pytest.mark.parametrize(
    "bps, expected",
    [(2_000_000, 2500), (100_000, 1600), (1_000_000, 1600), (1, 1600)],
)
def test_burst_bytes_10ms_bucket_with_floor(bps, expected):
    assert TcController(IFACE, ScriptedRunner()).burst_bytes(BitRate(bps)) == expected


def test_burst_bytes_2mbit_is_2500_not_string_stripped():
    tc = TcController(IFACE, ScriptedRunner())
    assert tc.burst_bytes(BitRate.from_rate_string("2mbit")) == 2500


@pytest.mark.parametrize(
    "bps, params",
    [
        (49_999, (200, 100, 20)),
        (50_000, (150, 80, 10)),
        (499_999, (150, 80, 10)),
        (500_000, (100, 50, 5)),
        (1_999_999, (100, 50, 5)),
        (2_000_000, (50, 25, 2)),
    ],
)
def test_netem_params_boundaries(bps, params):
    tc = TcController(IFACE, ScriptedRunner())
    assert tc.netem_params(BitRate(bps)) == params


# --- probe_root -------------------------------------------------------------


def test_probe_owned_from_json():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "10:", "root": True})})
    assert TcController(IFACE, runner).probe_root() is RootState.OWNED


def test_probe_absent_on_noqueue():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "noqueue", "handle": "0:", "root": True})})
    assert TcController(IFACE, runner).probe_root() is RootState.ABSENT


def test_probe_absent_on_empty_json_list():
    runner = ScriptedRunner({PROBE: _qdisc_json()})
    assert TcController(IFACE, runner).probe_root() is RootState.ABSENT


def test_probe_legacy_from_real_json_hex_default_string():
    # Real kernel output: htb default is stored as hex and printed as a string.
    runner = ScriptedRunner({PROBE: CommandResult(0, json.dumps([
        {"kind": "htb", "handle": "1:", "root": True,
         "options": {"r2q": 10, "default": "0x30", "direct_packets_stat": 0}}]), "")})
    assert TcController(IFACE, runner).probe_root() is RootState.LEGACY


def test_probe_legacy_from_json_int_default_30_still_accepted():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": "0x30"}})})
    assert TcController(IFACE, runner).probe_root() is RootState.LEGACY


def test_probe_foreign_json_hex_default_0x0_on_handle_1():
    runner = ScriptedRunner({PROBE: CommandResult(0, json.dumps([
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": "0x0"}}]), "")})
    assert TcController(IFACE, runner).probe_root() is RootState.FOREIGN


def test_probe_foreign_when_default_0_on_handle_1():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": 0}})})
    assert TcController(IFACE, runner).probe_root() is RootState.FOREIGN


def test_probe_foreign_other_handle():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "fq_codel", "handle": "8001:", "root": True})})
    assert TcController(IFACE, runner).probe_root() is RootState.FOREIGN


def test_probe_text_fallback_owned_when_json_unparseable():
    runner = ScriptedRunner({
        PROBE: CommandResult(1, "", "tc: unknown option -j"),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(
            0, "qdisc htb 10: root refcnt 2 r2q 10 default 0x1e direct_packets_stat 0\n", ""),
    })
    assert TcController(IFACE, runner).probe_root() is RootState.OWNED


def test_probe_text_fallback_legacy_real_hex_default_0x30():
    # Real kernel text output: "default 0x30" (hex), NOT 0x1e.
    runner = ScriptedRunner({
        PROBE: CommandResult(1, "", "no json"),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(
            0, "qdisc htb 1: root refcnt 2 r2q 10 default 0x30 direct_packets_stat 0\n", ""),
    })
    assert TcController(IFACE, runner).probe_root() is RootState.LEGACY


def test_probe_text_hex_default_0x1e_is_not_legacy():
    runner = ScriptedRunner({
        PROBE: CommandResult(1, "", "no json"),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(
            0, "qdisc htb 1: root refcnt 2 r2q 10 default 0x1e\n", ""),
    })
    assert TcController(IFACE, runner).probe_root() is RootState.FOREIGN


def test_probe_empty_json_list_falls_back_to_text_parse():
    runner = ScriptedRunner({
        PROBE: _qdisc_json(),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(
            0, "qdisc htb 1: root refcnt 2 r2q 10 default 0x30\n", ""),
    })
    assert TcController(IFACE, runner).probe_root() is RootState.LEGACY


def test_probe_text_fallback_absent_on_noqueue():
    runner = ScriptedRunner({
        PROBE: CommandResult(1, "", "no json"),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(
            0, "qdisc noqueue 0: root refcnt 2\n", ""),
    })
    assert TcController(IFACE, runner).probe_root() is RootState.ABSENT


def test_probe_raises_when_tc_unusable():
    runner = ScriptedRunner({
        PROBE: CommandResult(127, "", "tc: not found"),
        ("tc", "qdisc", "show", "dev", IFACE): CommandResult(127, "", "tc: not found"),
    })
    with pytest.raises(PolicyApplyError):
        TcController(IFACE, runner).probe_root()


# --- ensure_root ------------------------------------------------------------


def test_ensure_root_foreign_raises_without_root_add():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "fq_codel", "handle": "8001:", "root": True})})
    with pytest.raises(PolicyApplyError):
        TcController(IFACE, runner).ensure_root()
    assert not any("add" in a and "root" in a for a in _argvs(runner))


def test_ensure_root_legacy_raises_mentioning_flush_and_sends_nothing():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": "0x30"}})})
    with pytest.raises(PolicyApplyError, match="--flush"):
        TcController(IFACE, runner).ensure_root()
    assert not any("add" in a for a in _argvs(runner))


def test_ensure_root_absent_creates_root_then_default_class():
    runner = ScriptedRunner({
        PROBE: _qdisc_json({"kind": "noqueue", "handle": "0:", "root": True}),
        CLASS_SHOW: _qdisc_json(),
    })
    TcController(IFACE, runner).ensure_root()
    argvs = _argvs(runner)
    add_root = argvs.index(tuple(
        ["tc", "qdisc", "add", "dev", IFACE, "root", "handle", "10:", "htb", "default", "30"]))
    add_default = argvs.index(tuple(
        ["tc", "class", "add", "dev", IFACE, "parent", "10:", "classid", "10:30",
         "htb", "rate", "100gbit", "ceil", "100gbit"]))
    assert add_root < add_default


def test_ensure_root_owned_skips_root_add_and_creates_missing_default_class():
    runner = ScriptedRunner({
        PROBE: _qdisc_json({"kind": "htb", "handle": "10:", "root": True}),
        CLASS_SHOW: _qdisc_json(),
    })
    TcController(IFACE, runner).ensure_root()
    assert not any(a[1:3] == ("qdisc", "add") for a in _argvs(runner))
    assert any(a[1:3] == ("class", "add") and "10:30" in a for a in _argvs(runner))


def test_ensure_root_idempotent_when_default_class_exists():
    runner = ScriptedRunner({
        PROBE: _qdisc_json({"kind": "htb", "handle": "10:", "root": True}),
        CLASS_SHOW: _qdisc_json({"class": "htb", "handle": "10:30", "parent": "10:"}),
    })
    TcController(IFACE, runner).ensure_root()
    assert not any(a[1:3] == ("class", "add") for a in _argvs(runner))
    assert not any(a[1:3] == ("qdisc", "add") for a in _argvs(runner))


def test_preflight_returns_probe_state():
    runner = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "10:", "root": True})})
    assert TcController(IFACE, runner).preflight() is RootState.OWNED


# --- id allocation ----------------------------------------------------------


def test_id_allocator_never_returns_default_class_30():
    tc = TcController(IFACE, ScriptedRunner(), id_pool=range(1, 60))
    ids = [tc.allocate_id() for _ in range(58)]
    assert 30 not in ids
    assert ids[:3] == [1, 2, 3]


def test_default_id_pool_is_1_to_999_minus_30():
    tc = TcController(IFACE, ScriptedRunner())
    ids = [tc.allocate_id() for _ in range(998)]
    assert 30 not in ids and min(ids) == 1 and max(ids) == 999


def test_allocate_id_exhaustion_raises():
    tc = TcController(IFACE, ScriptedRunner(), id_pool=[1])
    tc.allocate_id()
    with pytest.raises(PolicyApplyError):
        tc.allocate_id()


# --- add_shape --------------------------------------------------------------


def _upload_v4_expected(limit_id=1):
    return [
        ("iptables", "-t", "mangle", "-A", "POSTROUTING", "-s", "10.0.0.5",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "MARK",
         "--set-mark", f"0x{limit_id:x}"),
        ("tc", "class", "add", "dev", IFACE, "parent", "10:0", "classid", f"10:{limit_id}",
         "htb", "rate", "2mbit", "ceil", "2mbit", "burst", "2500"),
        ("tc", "filter", "add", "dev", IFACE, "parent", "10:0", "protocol", "ip",
         "prio", str(limit_id), "handle", f"{limit_id:x}", "fw", "flowid", f"10:{limit_id}"),
    ]


def test_add_shape_upload_v4_argv_order_and_content():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        1, [V4], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)
    assert _argvs(runner) == _upload_v4_expected(1)


def test_add_shape_download_v4_uses_prerouting_destination():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        2, [V4], Direction.INCOMING, BitRate(2_000_000), LimitProfile.SHAPE)
    mark = _argvs(runner)[0]
    assert mark[:6] == ("iptables", "-t", "mangle", "-A", "PREROUTING", "-d")
    assert mark[-1] == "0x2"


def test_add_shape_v6_uses_ip6tables_and_ipv6_filter():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        3, [V6], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)
    argvs = _argvs(runner)
    assert argvs[0][0] == "ip6tables"
    assert argvs[0][5] == "-s" and argvs[0][6] == "fd00::5"
    filt = argvs[2]
    assert filt[filt.index("protocol") + 1] == "ipv6"
    assert filt[filt.index("prio") + 1] == "1003"


def test_add_shape_dual_stack_adds_mark_per_family_and_filter_per_family():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        4, [V4, V6], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)
    argvs = _argvs(runner)
    assert [a[0] for a in argvs].count("iptables") == 1
    assert [a[0] for a in argvs].count("ip6tables") == 1
    protos = [a[a.index("protocol") + 1] for a in argvs if "filter" in a]
    assert protos == ["ip", "ipv6"]


def test_add_shape_shape_profile_sends_no_netem():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        1, [V4], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)
    assert not any("netem" in a for a in _argvs(runner))


def test_add_shape_stealth_adds_netem_after_class_and_filter():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        1, [V4], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.STEALTH)
    argvs = _argvs(runner)
    netem_idx = next(i for i, a in enumerate(argvs) if "netem" in a)
    class_idx = next(i for i, a in enumerate(argvs) if "class" in a[:3])
    filter_idx = next(i for i, a in enumerate(argvs) if "filter" in a[:3])
    assert class_idx < filter_idx < netem_idx
    assert argvs[netem_idx] == (
        "tc", "qdisc", "add", "dev", IFACE, "parent", "10:1", "handle", "1001:",
        "netem", "delay", "50ms", "25ms", "loss", "2%",
    )


def test_add_shape_stealth_netem_params_follow_rate():
    runner = ScriptedRunner()
    TcController(IFACE, runner).add_shape(
        1, [V4], Direction.OUTGOING, BitRate(40_000), LimitProfile.STEALTH)
    netem = next(a for a in _argvs(runner) if "netem" in a)
    assert netem[netem.index("delay"): netem.index("delay") + 3] == ("delay", "200ms", "100ms")


def test_add_shape_mid_sequence_failure_rolls_back_in_reverse_and_raises():
    runner = ScriptedRunner(
        fail_argv=lambda a: "netem" in a)
    tc = TcController(IFACE, runner)
    with pytest.raises(PolicyApplyError):
        tc.add_shape(1, [V4, V6], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.STEALTH)
    argvs = _argvs(runner)
    fail_at = next(i for i, a in enumerate(argvs) if "netem" in a)
    rollback = argvs[fail_at + 1:]
    assert rollback == [
        ("tc", "filter", "del", "dev", IFACE, "parent", "10:0", "prio", "1001"),
        ("tc", "filter", "del", "dev", IFACE, "parent", "10:0", "prio", "1"),
        ("tc", "class", "del", "dev", IFACE, "parent", "10:0", "classid", "10:1"),
        ("ip6tables", "-t", "mangle", "-D", "POSTROUTING", "-s", "fd00::5",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "MARK", "--set-mark", "0x1"),
        ("iptables", "-t", "mangle", "-D", "POSTROUTING", "-s", "10.0.0.5",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "MARK", "--set-mark", "0x1"),
    ]


def test_add_shape_rejects_reserved_default_class_id():
    with pytest.raises(ValueError):
        TcController(IFACE, ScriptedRunner()).add_shape(
            30, [V4], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)


def test_ensure_root_failed_default_class_add_removes_root_we_created():
    runner = ScriptedRunner(
        answers={PROBE: _qdisc_json({"kind": "noqueue", "handle": "0:", "root": True}),
                 CLASS_SHOW: _qdisc_json()},
        fail_argv=lambda a: a[1:3] == ("class", "add"),
    )
    with pytest.raises(PolicyApplyError):
        TcController(IFACE, runner).ensure_root()
    assert ("tc", "qdisc", "del", "dev", IFACE, "root") in _argvs(runner)


def test_add_shape_failure_on_first_command_raises_without_rollback():
    runner = ScriptedRunner(fail_argv=lambda a: a[0] == "iptables")
    with pytest.raises(PolicyApplyError):
        TcController(IFACE, runner).add_shape(
            1, [V4], Direction.OUTGOING, BitRate(2_000_000), LimitProfile.SHAPE)
    assert len(_argvs(runner)) == 1


def test_add_shape_rejects_bad_direction():
    with pytest.raises(ValueError):
        TcController(IFACE, ScriptedRunner()).add_shape(
            1, [V4], Direction.BOTH, BitRate(2_000_000), LimitProfile.SHAPE)


# --- remove_shape -----------------------------------------------------------


def test_remove_shape_order_filter_netem_class_mark():
    runner = ScriptedRunner()
    TcController(IFACE, runner).remove_shape(
        1, [V4], Direction.OUTGOING, LimitProfile.STEALTH)
    assert _argvs(runner) == [
        ("tc", "filter", "del", "dev", IFACE, "parent", "10:0", "prio", "1"),
        ("tc", "qdisc", "del", "dev", IFACE, "handle", "1001:"),
        ("tc", "class", "del", "dev", IFACE, "parent", "10:0", "classid", "10:1"),
        ("iptables", "-t", "mangle", "-D", "POSTROUTING", "-s", "10.0.0.5",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "MARK", "--set-mark", "0x1"),
    ]


def test_remove_shape_failure_says_state_unknown():
    runner = ScriptedRunner(fail_argv=lambda a: a[0] == "tc" and "class" in a and "del" in a)
    with pytest.raises(PolicyApplyError, match="state unknown"):
        TcController(IFACE, runner).remove_shape(
            1, [V4], Direction.OUTGOING, LimitProfile.SHAPE)


def test_remove_shape_shape_profile_skips_netem():
    runner = ScriptedRunner()
    TcController(IFACE, runner).remove_shape(
        1, [V4], Direction.OUTGOING, LimitProfile.SHAPE)
    assert not any("netem" in a or "qdisc" in a for a in _argvs(runner))


def test_remove_shape_raises_on_failure():
    runner = ScriptedRunner(fail_argv=lambda a: a[0] == "tc" and "class" in a and "del" in a)
    with pytest.raises(PolicyApplyError):
        TcController(IFACE, runner).remove_shape(
            1, [V4], Direction.OUTGOING, LimitProfile.SHAPE)


# --- cleanup guards ---------------------------------------------------------


def test_cleanup_owned_deletes_root_only_when_owned():
    owned = ScriptedRunner({PROBE: _qdisc_json({"kind": "htb", "handle": "10:", "root": True})})
    TcController(IFACE, owned).cleanup_owned()
    assert ("tc", "qdisc", "del", "dev", IFACE, "root") in _argvs(owned)

    legacy = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": "0x30"}})})
    TcController(IFACE, legacy).cleanup_owned()
    assert not any(a[1:3] == ("qdisc", "del") for a in _argvs(legacy))

    foreign = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "fq_codel", "handle": "8001:", "root": True})})
    TcController(IFACE, foreign).cleanup_owned()
    assert not any(a[1:3] == ("qdisc", "del") for a in _argvs(foreign))


def test_remove_legacy_root_deletes_only_when_legacy():
    legacy = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "1:", "root": True, "options": {"default": "0x30"}})})
    assert TcController(IFACE, legacy).remove_legacy_root() is True
    assert ("tc", "qdisc", "del", "dev", IFACE, "root") in _argvs(legacy)

    owned = ScriptedRunner({PROBE: _qdisc_json(
        {"kind": "htb", "handle": "10:", "root": True})})
    assert TcController(IFACE, owned).remove_legacy_root() is False
    assert not any(a[1:3] == ("qdisc", "del") for a in _argvs(owned))

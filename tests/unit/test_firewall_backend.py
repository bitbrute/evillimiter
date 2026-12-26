"""Tests for the transactional directional firewall backend."""

from __future__ import annotations

import pytest

from evillimiter.networking.errors import CommandResult, PolicyApplyError, PreflightError
from evillimiter.networking.firewall import (
    FirewallSetNames,
    IpSetFirewallBackend,
    MembershipChange,
    SequentialFirewallBackend,
    make_firewall_backend,
)
from evillimiter.networking.policy_model import Direction
from tests.fakes import FakeCommandRunner

OK = CommandResult(0, "", "")
FAIL = CommandResult(1, "", "boom")
ABSENT_RULE = CommandResult(1, "", "iptables: Bad rule (does not exist).")
ABSENT_SET = CommandResult(1, "", "ipset v7.x: The set with the given name does not exist")
OUT4 = "evillimiter_v2_block_out"
IN4 = "evillimiter_v2_block_in"
OUT6 = "evillimiter_v2_block6_out"
IN6 = "evillimiter_v2_block6_in"


def _which(present):
    return lambda name: f"/usr/sbin/{name}" if name in present else None


ALL = {"iptables", "ip6tables", "ipset"}


def _argvs(runner):
    return [call.argv for call in runner.calls]


def _tcp_spec(set_name, match):
    return (
        "-m", "set", "--match-set", set_name, match,
        "-p", "tcp", "-m", "comment", "--comment", "evillimiter-v2",
        "-j", "REJECT", "--reject-with", "tcp-reset",
    )


def _generic_spec(set_name, match):
    return (
        "-m", "set", "--match-set", set_name, match,
        "-m", "comment", "--comment", "evillimiter-v2", "-j", "REJECT",
    )


def test_set_name_mapping():
    backend = IpSetFirewallBackend(FakeCommandRunner())
    assert backend.set_name(Direction.OUTGOING, 4) == OUT4
    assert backend.set_name(Direction.INCOMING, 6) == IN6
    assert backend.set_name(Direction.INCOMING, 4) == IN4
    assert backend.set_name(Direction.OUTGOING, 6) == OUT6


def test_set_name_rejects_bad_direction_and_family():
    backend = IpSetFirewallBackend(FakeCommandRunner())
    with pytest.raises(ValueError):
        backend.set_name(Direction.BOTH, 4)
    with pytest.raises(ValueError):
        backend.set_name(Direction.OUTGOING, 5)


def test_membership_change_rejects_injected_text():
    with pytest.raises(ValueError):
        MembershipChange(OUT4, "1.2.3.4\nflush x", True)


def test_ensure_rules_creates_sets_then_checks_then_appends():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[:2] in (("iptables", "-C"), ("ip6tables", "-C")), ABSENT_RULE)
    IpSetFirewallBackend(runner).ensure_rules()
    argvs = _argvs(runner)
    assert argvs[0] == ("ipset", "create", OUT4, "hash:ip", "family", "inet", "-exist")
    assert argvs[1] == ("ipset", "create", IN4, "hash:ip", "family", "inet", "-exist")
    assert ("ipset", "create", OUT6, "hash:ip", "family", "inet6", "-exist") in argvs
    assert ("ipset", "create", IN6, "hash:ip", "family", "inet6", "-exist") in argvs
    # OUTGOING matches src, INCOMING matches dst; tcp reset precedes generic reject
    assert ("iptables", "-C", "FORWARD", *_tcp_spec(OUT4, "src")) in argvs
    assert ("iptables", "-A", "FORWARD", *_tcp_spec(OUT4, "src")) in argvs
    assert ("iptables", "-A", "FORWARD", *_generic_spec(OUT4, "src")) in argvs
    assert ("iptables", "-A", "FORWARD", *_tcp_spec(IN4, "dst")) in argvs
    assert ("ip6tables", "-A", "FORWARD", *_generic_spec(IN6, "dst")) in argvs
    assert argvs.index(("iptables", "-A", "FORWARD", *_tcp_spec(OUT4, "src"))) < argvs.index(
        ("iptables", "-A", "FORWARD", *_generic_spec(OUT4, "src"))
    )


def test_ensure_rules_accepts_real_iptables_absent_wording():
    # Real iptables -C on a missing rule prints this, not "does not exist".
    real_absent = CommandResult(1, "", "iptables: Bad rule (does a matching rule exist in that chain?).")
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[1] == "-C", real_absent)
    IpSetFirewallBackend(runner).ensure_rules()  # must append, not raise
    assert any("-A" in a for a in _argvs(runner))


def test_ensure_rules_second_call_is_idempotent():
    runner = FakeCommandRunner()  # every -C returns rc 0 => rule present
    IpSetFirewallBackend(runner).ensure_rules()
    assert not [a for a in _argvs(runner) if "-A" in a]
    assert any(a[:3] == ("iptables", "-C", "FORWARD") for a in _argvs(runner))


def test_ensure_rules_failure_rolls_back_added_rules_and_raises():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[1] == "-C", ABSENT_RULE)
    runner.fail_on(lambda c: c.argv[:2] == ("ip6tables", "-A"), FAIL)
    with pytest.raises(PolicyApplyError):
        IpSetFirewallBackend(runner).ensure_rules()
    removed = [a for a in _argvs(runner) if a[1] == "-D"]
    assert removed, "rules added before the failure must be removed"
    assert all("evillimiter-v2" in a for a in removed)


def test_apply_membership_single_restore_exact_stdin():
    runner = FakeCommandRunner()
    IpSetFirewallBackend(runner).apply_membership(
        [
            MembershipChange(OUT4, "192.168.1.10", True),
            MembershipChange(OUT4, "192.168.1.20", True),
            MembershipChange(OUT4, "192.168.1.30", False),
        ]
    )
    restores = [c for c in runner.calls if c.argv[:2] == ("ipset", "restore")]
    assert len(restores) == 1
    assert restores[0].argv == ("ipset", "restore", "-exist")
    assert restores[0].input_text.splitlines() == [
        f"add {OUT4} 192.168.1.10",
        f"add {OUT4} 192.168.1.20",
        f"del {OUT4} 192.168.1.30",
    ]


def test_apply_membership_empty_is_zero_calls():
    runner = FakeCommandRunner()
    IpSetFirewallBackend(runner).apply_membership([])
    assert runner.calls == []


def test_apply_membership_restore_failure_restores_snapshot_and_raises():
    runner = FakeCommandRunner()
    runner.queue(CommandResult(0, f"create {OUT4} hash:ip\nadd {OUT4} 192.168.1.9\n", ""))
    runner.fail_on(
        lambda c: c.argv[:2] == ("ipset", "restore") and "add" in (c.input_text or "")
        and "192.168.1.10" in (c.input_text or ""),
        FAIL,
    )
    with pytest.raises(PolicyApplyError):
        IpSetFirewallBackend(runner).apply_membership(
            [MembershipChange(OUT4, "192.168.1.10", True)]
        )
    restores = [c for c in runner.calls if c.argv[:2] == ("ipset", "restore")]
    assert len(restores) == 2
    assert restores[1].input_text.splitlines() == [
        f"flush {OUT4}",
        f"add {OUT4} 192.168.1.9",
    ]


def test_snapshot_parses_members_and_raises_when_save_fails():
    runner = FakeCommandRunner()
    runner.queue(CommandResult(
        0,
        f"create {OUT4} hash:ip family inet\nadd {OUT4} 192.168.1.10\nadd {OUT4} 192.168.1.11 timeout 0\n",
        "",
    ))
    snap = IpSetFirewallBackend(runner).snapshot([OUT4])
    assert snap == {OUT4: frozenset({"192.168.1.10", "192.168.1.11"})}

    runner.fail_on(lambda c: c.argv[:2] == ("ipset", "save"), FAIL)
    with pytest.raises(PolicyApplyError):
        IpSetFirewallBackend(runner).snapshot([IN4])


def test_restore_snapshot_failure_raises():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[:2] == ("ipset", "restore"), FAIL)
    with pytest.raises(PolicyApplyError):
        IpSetFirewallBackend(runner).restore_snapshot({OUT4: frozenset()})


def test_remove_owned_rules_only_deletes_owned_specs():
    runner = FakeCommandRunner()
    IpSetFirewallBackend(runner).remove_owned_rules()
    deletes = [a for a in _argvs(runner) if a[1] == "-D"]
    assert deletes
    assert all("evillimiter-v2" in a for a in deletes)
    assert all(a[0] in ("iptables", "ip6tables") and a[2] == "FORWARD" for a in deletes)


def test_destroy_owned_sets_only_our_names():
    runner = FakeCommandRunner()
    IpSetFirewallBackend(runner).destroy_owned_sets()
    names = [a[2] for a in _argvs(runner) if a[:2] == ("ipset", "destroy")]
    assert set(names) == {OUT4, IN4, OUT6, IN6}
    assert set(names) == set(vars(FirewallSetNames()).values())


def test_list_owned_rules_matches_desired_specs():
    rules = IpSetFirewallBackend(FakeCommandRunner()).list_owned_rules()
    assert ("iptables", *_tcp_spec(OUT4, "src")) in rules
    assert ("ip6tables", *_generic_spec(IN6, "dst")) in rules


def test_preflight_reports_missing_ipset():
    pre = IpSetFirewallBackend(FakeCommandRunner(), which=_which({"iptables", "ip6tables"})).preflight()
    assert pre.missing == ("ipset",)
    assert pre.ipset_ok is False
    assert pre.ipv6_ok is True


def test_missing_ipset_selects_sequential_with_tracked_rules_only():
    runner = FakeCommandRunner()
    backend = make_firewall_backend(runner, which=_which({"iptables", "ip6tables"}))
    assert isinstance(backend, SequentialFirewallBackend)

    backend.ensure_rules()
    assert runner.calls == []
    backend.apply_membership([MembershipChange(OUT4, "192.168.1.10", True)])
    assert _argvs(runner) == [
        ("iptables", "-I", "FORWARD", "-s", "192.168.1.10",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "REJECT"),
    ]

    runner.calls.clear()
    backend.remove_owned_rules()
    assert _argvs(runner) == [
        ("iptables", "-D", "FORWARD", "-s", "192.168.1.10",
         "-m", "comment", "--comment", "evillimiter-v2", "-j", "REJECT"),
    ]
    assert backend.list_owned_rules() == ()

    runner.calls.clear()
    backend.destroy_owned_sets()
    assert runner.calls == []


def test_sequential_rolls_back_on_failure():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: "192.168.1.20" in c.argv and c.argv[1] == "-I", FAIL)
    backend = SequentialFirewallBackend(runner)
    with pytest.raises(PolicyApplyError):
        backend.apply_membership([
            MembershipChange(OUT4, "192.168.1.10", True),
            MembershipChange(OUT4, "192.168.1.20", True),
        ])
    last = _argvs(runner)[-1]
    assert last[1] == "-D" and "192.168.1.10" in last
    assert backend.list_owned_rules() == ()


def test_sequential_skips_untracked_delete_and_duplicate_add():
    runner = FakeCommandRunner()
    backend = SequentialFirewallBackend(runner)
    backend.apply_membership([MembershipChange(OUT4, "192.168.1.10", False)])
    assert runner.calls == []
    backend.apply_membership([MembershipChange(OUT4, "192.168.1.10", True)] * 2)
    assert len(runner.calls) == 1


def test_sequential_ipv6_uses_ip6tables_and_dst():
    runner = FakeCommandRunner()
    SequentialFirewallBackend(runner).apply_membership(
        [MembershipChange(IN6, "2001:db8::10", True)]
    )
    assert _argvs(runner)[0][:4] == ("ip6tables", "-I", "FORWARD", "-d")
    assert _argvs(runner)[0][4] == "2001:db8::10"


def test_make_firewall_backend_raises_without_iptables():
    with pytest.raises(PreflightError):
        make_firewall_backend(FakeCommandRunner(), which=_which({"ipset"}))


# ---- fix round 1 ----------------------------------------------------------

def test_ipset_family_mismatch_rejected_before_commands():
    with pytest.raises(ValueError):
        MembershipChange(OUT4, "2001:db8::10", True)
    with pytest.raises(ValueError):
        MembershipChange(OUT6, "192.168.1.10", True)


def test_preflight_missing_ip6tables_is_clear_failure():
    pre = IpSetFirewallBackend(FakeCommandRunner(), which=_which({"iptables", "ipset"})).preflight()
    assert pre.missing == ("ip6tables",)
    assert pre.ipv6_ok is False
    with pytest.raises(PreflightError, match="ip6tables"):
        make_firewall_backend(FakeCommandRunner(), which=_which({"iptables", "ipset"}))


def test_ensure_rules_ipset_create_failure_raises_before_rules():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[:2] == ("ipset", "create"), FAIL)
    with pytest.raises(PolicyApplyError, match="creating ipset"):
        IpSetFirewallBackend(runner).ensure_rules()
    assert not [a for a in _argvs(runner) if a[0] in ("iptables", "ip6tables")]


def test_remove_owned_rules_other_check_error_raises():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[1] == "-C", FAIL)  # not "does not exist"
    with pytest.raises(PolicyApplyError):
        IpSetFirewallBackend(runner).remove_owned_rules()
    assert not [a for a in _argvs(runner) if a[1] == "-D"]


def test_remove_owned_rules_delete_failure_raises():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[1] == "-D", FAIL)
    with pytest.raises(PolicyApplyError, match="removing"):
        IpSetFirewallBackend(runner).remove_owned_rules()


def test_destroy_owned_sets_real_failure_raises():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[:2] == ("ipset", "destroy"), FAIL)
    with pytest.raises(PolicyApplyError, match="destroying"):
        IpSetFirewallBackend(runner).destroy_owned_sets()


def test_destroy_owned_sets_absent_set_is_success():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[:2] == ("ipset", "destroy"), ABSENT_SET)
    IpSetFirewallBackend(runner).destroy_owned_sets()
    assert len([a for a in _argvs(runner) if a[:2] == ("ipset", "destroy")]) == 4


def test_undo_failure_raises_partial_rollback_not_clean():
    runner = FakeCommandRunner()
    # 10 succeeds, 20 fails; undo of 10 (-D) also fails
    runner.fail_on(lambda c: "192.168.1.20" in c.argv and c.argv[1] == "-I", FAIL)
    runner.fail_on(lambda c: "192.168.1.10" in c.argv and c.argv[1] == "-D", FAIL)
    backend = SequentialFirewallBackend(runner)
    with pytest.raises(PolicyApplyError, match="partial rollback") as info:
        backend.apply_membership([
            MembershipChange(OUT4, "192.168.1.10", True),
            MembershipChange(OUT4, "192.168.1.20", True),
        ])
    assert "rolled back" not in str(info.value)


def test_sequential_removal_branch_rollback_reinserts_rule():
    runner = FakeCommandRunner()
    backend = SequentialFirewallBackend(runner)
    backend.apply_membership([MembershipChange(OUT4, "192.168.1.10", True)])
    runner.calls.clear()
    runner.fail_on(lambda c: "192.168.1.20" in c.argv and c.argv[1] == "-I", FAIL)
    # removal of .10 succeeds, add of .20 fails -> .10 must be re-inserted
    with pytest.raises(PolicyApplyError, match="rolled back"):
        backend.apply_membership([
            MembershipChange(OUT4, "192.168.1.10", False),
            MembershipChange(OUT4, "192.168.1.20", True),
        ])
    argvs = _argvs(runner)
    assert argvs[0][1] == "-D" and "192.168.1.10" in argvs[0]
    assert argvs[-1][1] == "-I" and "192.168.1.10" in argvs[-1]
    assert [r[-1] for r in backend.list_owned_rules()] == ["REJECT"]
    assert "192.168.1.10" in backend.list_owned_rules()[0]


def test_sequential_removal_failure_undoes_prior_adds():
    runner = FakeCommandRunner()
    backend = SequentialFirewallBackend(runner)
    backend.apply_membership([MembershipChange(OUT4, "192.168.1.10", True)])
    runner.calls.clear()
    runner.fail_on(lambda c: "192.168.1.10" in c.argv and c.argv[1] == "-D", FAIL)
    with pytest.raises(PolicyApplyError):
        backend.apply_membership([
            MembershipChange(OUT4, "192.168.1.20", True),
            MembershipChange(OUT4, "192.168.1.10", False),
        ])
    argvs = _argvs(runner)
    assert argvs[-1][1] == "-D" and "192.168.1.20" in argvs[-1]


def test_ensure_rules_second_add_fails_and_undo_fails_is_partial_rollback():
    runner = FakeCommandRunner()
    runner.fail_on(lambda c: c.argv[1] == "-C", ABSENT_RULE)
    # first -A (tcp reset, OUT4 src) succeeds, second -A (generic) fails,
    # then the undo -D of the first rule also fails.
    runner.fail_on(
        lambda c: c.argv[1] == "-A" and "--reject-with" not in c.argv and c.argv[0] == "iptables",
        FAIL,
    )
    runner.fail_on(lambda c: c.argv[1] == "-D", FAIL)
    with pytest.raises(PolicyApplyError, match="partial rollback") as info:
        IpSetFirewallBackend(runner).ensure_rules()
    assert "rolled back" not in str(info.value)

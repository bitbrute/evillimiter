"""Tests for NetworkJanitor recover() and flush()."""
from __future__ import annotations

import json
import pytest

from evillimiter.networking.errors import CommandResult
from evillimiter.networking.janitor import FlushReport, NetworkJanitor
from evillimiter.networking.state_marker import RuntimeOwnership, RuntimeStateStore
from evillimiter.networking.traffic_control import RootState, TcController
from evillimiter.networking.firewall import IpSetFirewallBackend, FirewallSetNames
from tests.fakes import FakeCommandRunner

IFACE = "eth0"
OK = CommandResult(0, "", "")
RULE_ABSENT = CommandResult(1, "", "iptables: Bad rule (does not exist).")
SET_ABSENT = CommandResult(1, "", "ipset: The set with the given name does not exist")

# tc probe argv used by TcController.probe_root
PROBE_JSON = ("tc", "-j", "qdisc", "show", "dev", IFACE)
PROBE_TEXT = ("tc", "qdisc", "show", "dev", IFACE)


def _qdisc_json(*entries):
    return CommandResult(0, json.dumps(list(entries)), "")


def _make_marker(tmp_path, pid=12345, iface=IFACE, v4=1, v6=0, owned=None):
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: p == 99999,  # only 99999 counts as "alive"
    )
    store.save(RuntimeOwnership(
        schema_version=1,
        pid=pid,
        interface=iface,
        original_ipv4_forward=v4,
        original_ipv6_iface_forward=v6,
        owned_tc_handle=owned,
    ))
    return store


def _fake_forwarding(tmp_path):
    """Return (reader, writer, ipv6_reader, ipv6_writer) backed by a dict."""
    state = {"ipv4": 1, "ipv6": 0}
    def reader():
        return state["ipv4"]
    def writer(v):
        state["ipv4"] = v
    def v6_reader():
        return state["ipv6"]
    def v6_writer(v):
        state["ipv6"] = v
    return reader, writer, v6_reader, v6_writer, state


class FakeFirewall:
    """Minimal firewall double: records calls, no exceptions by default."""

    def __init__(self, fail_remove=False, fail_destroy=False, fail_list=False):
        self.fail_remove = fail_remove
        self.fail_destroy = fail_destroy
        self.fail_list = fail_list
        self.remove_calls = 0
        self.destroy_calls = 0
        self.rules = [("iptables", "-C", "FORWARD")]

    def remove_owned_rules(self):
        if self.fail_remove:
            raise RuntimeError("firewall remove failed")
        self.remove_calls += 1

    def destroy_owned_sets(self):
        if self.fail_destroy:
            raise RuntimeError("firewall destroy failed")
        self.destroy_calls += 1

    def list_owned_rules(self):
        if self.fail_list:
            raise RuntimeError("list failed")
        return tuple(self.rules)


def _make_janitor(
    tmp_path,
    *,
    pid=12345,
    iface=IFACE,
    v4=1,
    v6=0,
    owned=None,
    probe_state=RootState.ABSENT,
    firewall=None,
    tc=None,
):
    store = _make_marker(tmp_path, pid=pid, iface=iface, v4=v4, v6=v6, owned=owned)
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)

    if tc is None:
        # Build a TcController with a scripted fake runner that reports
        # the desired probe state.
        probe_result = {
            RootState.ABSENT: _qdisc_json({"kind": "noqueue", "handle": "0:", "root": True}),
            RootState.OWNED: _qdisc_json({"kind": "htb", "handle": "10:", "root": True,
                                         "options": {"default": "0x30"}}),
            RootState.LEGACY: _qdisc_json({"kind": "htb", "handle": "1:", "root": True,
                                          "options": {"default": "0x30"}}),
            RootState.FOREIGN: _qdisc_json({"kind": "fq_codel", "handle": "8001:", "root": True}),
        }[probe_state]

        runner = FakeCommandRunner()
        # flush() probes the root in _delete_tc_root and remove_legacy_root()
        # probes again, so the JSON probe must be queued once per call.
        for _ in range(2):
            runner.queue(probe_result)

        # For OWNED/LEGACY the delete command must also succeed.
        if probe_state is RootState.OWNED:
            runner.queue(OK)  # tc qdisc del
        if probe_state is RootState.LEGACY:
            runner.queue(OK)  # tc qdisc del for legacy

        tc = TcController(IFACE, runner)

    janitor = NetworkJanitor(
        IFACE,
        FakeCommandRunner(),
        firewall=firewall,
        tc=tc,
        state_store=store,
        forward_reader=fwd_r,
        forward_writer=fwd_w,
        ipv6_forward_reader=v6r,
        ipv6_forward_writer=v6w,
    )
    return janitor, store, fwd_state


# ============================================================================
# recover()
# ============================================================================

def test_recover_dead_pid_restores_forwarding(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, v4=1, v6=0, owned="10:", probe_state=RootState.OWNED,
    )
    report = janitor.recover()
    assert report.forwarding_restored
    assert fwd_state["ipv4"] == 1
    assert fwd_state["ipv6"] == 0
    # marker cleared
    assert store.load() is None
    # owned qdisc deleted
    assert report.qdisc_removed


def test_recover_dead_pid_no_tc_root(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, v4=0, v6=1, owned=None, probe_state=RootState.ABSENT,
    )
    report = janitor.recover()
    assert report.forwarding_restored
    assert fwd_state["ipv4"] == 0
    assert fwd_state["ipv6"] == 1
    assert not report.qdisc_removed


def test_recover_live_pid_refuses(tmp_path):
    # pid 99999 is "alive" per our fake
    store = _make_marker(tmp_path, pid=99999)
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=fwd_r, forward_writer=fwd_w,
        ipv6_forward_reader=v6r, ipv6_forward_writer=v6w,
    )
    report = janitor.recover()
    assert not report.forwarding_restored
    assert fwd_state["ipv4"] == 1  # untouched
    assert any("alive" in w for w in report.warnings)
    assert report.refused is True
    # marker NOT cleared
    assert store.load() is not None


def test_recover_different_interface_refuses(tmp_path):
    store = _make_marker(tmp_path, iface="wlan0")
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=fwd_r, forward_writer=fwd_w,
        ipv6_forward_reader=v6r, ipv6_forward_writer=v6w,
    )
    report = janitor.recover()
    assert not report.forwarding_restored
    assert any("wlan0" in w for w in report.warnings)
    assert report.refused is True
    # marker NOT cleared
    assert store.load() is not None


def test_recover_no_marker_leaves_forwarding_untouched(tmp_path):
    # No marker saved
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)
    fwd_state["ipv4"] = 1
    fwd_state["ipv6"] = 1
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=fwd_r, forward_writer=fwd_w,
        ipv6_forward_reader=v6r, ipv6_forward_writer=v6w,
    )
    report = janitor.recover()
    assert not report.forwarding_restored
    # Forwarding values unchanged
    assert fwd_state["ipv4"] == 1
    assert fwd_state["ipv6"] == 1


def test_recover_no_marker_reports_leftover_owned_rules(tmp_path):
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    firewall = FakeFirewall()
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(),
        firewall=firewall, state_store=store,
        forward_reader=lambda: 0, forward_writer=lambda v: None,
        ipv6_forward_reader=lambda: 0, ipv6_forward_writer=lambda v: None,
    )
    report = janitor.recover()
    # Leftover warning should mention --flush
    assert any("--flush" in w for w in report.warnings)


def test_recover_foreign_root_untouched(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, probe_state=RootState.FOREIGN,
    )
    report = janitor.recover()
    # Foreign root should NOT be deleted
    assert not report.qdisc_removed
    assert not report.legacy_qdisc_removed


# ============================================================================
# flush()
# ============================================================================

def test_flush_owned_root_removed(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, probe_state=RootState.OWNED, owned="10:",
    )
    report = janitor.flush()
    assert report.qdisc_removed
    assert not report.legacy_qdisc_removed


def test_flush_legacy_root_removed(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, probe_state=RootState.LEGACY,
    )
    report = janitor.flush()
    assert not report.qdisc_removed
    assert report.legacy_qdisc_removed


def test_flush_foreign_root_untouched(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, probe_state=RootState.FOREIGN,
    )
    report = janitor.flush()
    assert not report.qdisc_removed
    assert not report.legacy_qdisc_removed


def test_flush_absent_root_no_delete(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, probe_state=RootState.ABSENT,
    )
    report = janitor.flush()
    assert not report.qdisc_removed
    assert not report.legacy_qdisc_removed


def test_flush_no_marker_no_forwarding_change(tmp_path):
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)
    fwd_state["ipv4"] = 1
    fwd_state["ipv6"] = 0
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=fwd_r, forward_writer=fwd_w,
        ipv6_forward_reader=v6r, ipv6_forward_writer=v6w,
    )
    report = janitor.flush()
    assert not report.forwarding_restored
    assert any("no runtime marker" in w for w in report.warnings)
    # Forwarding unchanged
    assert fwd_state["ipv4"] == 1


def test_flush_dead_pid_restores_forwarding(tmp_path):
    janitor, store, fwd_state = _make_janitor(
        tmp_path, pid=12345, v4=0, v6=1, probe_state=RootState.ABSENT,
    )
    report = janitor.flush()
    assert report.forwarding_restored
    assert fwd_state["ipv4"] == 0
    assert fwd_state["ipv6"] == 1


def test_flush_live_pid_no_forwarding_restore(tmp_path):
    # pid 99999 is alive
    store = _make_marker(tmp_path, pid=99999, v4=0, v6=1)
    fwd_r, fwd_w, v6r, v6w, fwd_state = _fake_forwarding(tmp_path)
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=fwd_r, forward_writer=fwd_w,
        ipv6_forward_reader=v6r, ipv6_forward_writer=v6w,
    )
    report = janitor.flush()
    assert not report.forwarding_restored


def test_flush_removes_owned_rules_via_firewall(tmp_path):
    firewall = FakeFirewall()
    janitor, store, _ = _make_janitor(
        tmp_path, pid=12345, firewall=firewall, probe_state=RootState.ABSENT,
    )
    report = janitor.flush()
    assert "owned v2 rules" in report.removed_rules
    assert "owned v2 sets" in report.destroyed_sets
    assert firewall.remove_calls == 1
    assert firewall.destroy_calls == 1


def test_flush_removes_legacy_rule_only_after_check(tmp_path):
    runner = FakeCommandRunner()
    # Legacy rule -C returns OK (rule exists), -D returns OK
    runner.queue(CommandResult(0, "", ""))  # iptables -C (exists)
    runner.queue(CommandResult(0, "", ""))  # iptables -D
    runner.queue(CommandResult(0, "", ""))  # ipset destroy evillimiter_blocked

    janitor = NetworkJanitor(
        IFACE, runner,
        state_store=RuntimeStateStore(
            path=__import__("tempfile").TemporaryDirectory().name + "/state.json",
            is_pid_alive=lambda p: False,
        ),
        forward_reader=lambda: 0, forward_writer=lambda v: None,
        ipv6_forward_reader=lambda: 0, ipv6_forward_writer=lambda v: None,
    )
    report = janitor.flush()
    assert "legacy evillimiter_blocked rule" in report.removed_rules
    assert "legacy evillimiter_blocked set" in report.destroyed_sets


def test_flush_legacy_rule_absent_no_error(tmp_path):
    runner = FakeCommandRunner()
    # -C returns "does not exist" -> rule not present, skip -D
    runner.queue(RULE_ABSENT)
    runner.queue(SET_ABSENT)  # ipset destroy also absent

    store = RuntimeStateStore(
        path=__import__("tempfile").TemporaryDirectory().name + "/state.json",
        is_pid_alive=lambda p: False,
    )
    janitor = NetworkJanitor(
        IFACE, runner, state_store=store,
        forward_reader=lambda: 0, forward_writer=lambda v: None,
        ipv6_forward_reader=lambda: 0, ipv6_forward_writer=lambda v: None,
    )
    report = janitor.flush()
    # No legacy rule in report.removed_rules (it was absent)
    assert "legacy evillimiter_blocked rule" not in report.removed_rules


def test_flush_missing_tools_no_traceback(tmp_path):
    runner = FakeCommandRunner()
    # iptables -C fails with "command not found"
    runner.queue(CommandResult(127, "", "iptables: command not found"))
    runner.queue(CommandResult(127, "", "ipset: command not found"))

    store = RuntimeStateStore(
        path=__import__("tempfile").TemporaryDirectory().name + "/state.json",
        is_pid_alive=lambda p: False,
    )
    janitor = NetworkJanitor(
        IFACE, runner, state_store=store,
        forward_reader=lambda: 0, forward_writer=lambda v: None,
        ipv6_forward_reader=lambda: 0, ipv6_forward_writer=lambda v: None,
    )
    # Should not raise
    report = janitor.flush()
    # Warnings about missing tools
    assert any("cannot check" in w for w in report.warnings)


def test_owned_root_present_true_when_owned(tmp_path):
    janitor, store, _ = _make_janitor(
        tmp_path, probe_state=RootState.OWNED,
    )
    assert janitor.owned_root_present() is True


def test_owned_root_present_false_when_absent(tmp_path):
    janitor, store, _ = _make_janitor(
        tmp_path, probe_state=RootState.ABSENT,
    )
    assert janitor.owned_root_present() is False


def test_owned_root_present_false_when_no_tc(tmp_path):
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: False,
    )
    janitor = NetworkJanitor(
        IFACE, FakeCommandRunner(), state_store=store,
        forward_reader=lambda: 0, forward_writer=lambda v: None,
        ipv6_forward_reader=lambda: 0, ipv6_forward_writer=lambda v: None,
    )
    assert janitor.owned_root_present() is False



# --- Phase 2 fix round 1: A+E own-pid restore, B optional v6, D flush order ---

def _own_alive_janitor(tmp_path, fwd_ipv4=1):
    import os
    store = RuntimeStateStore(
        path=tmp_path / "state.json",
        is_pid_alive=lambda p: p == os.getpid(),
    )
    store.save(RuntimeOwnership(
        schema_version=1, pid=os.getpid(), interface=IFACE,
        original_ipv4_forward=0, original_ipv6_iface_forward=0,
    ))
    fwd = _fake_forwarding(tmp_path)
    fwd[4]["ipv4"] = fwd_ipv4
    jan = NetworkJanitor(
        IFACE, FakeCommandRunner(), firewall=FakeFirewall(), tc=None,
        state_store=store,
        forward_reader=fwd[0], forward_writer=fwd[1],
        ipv6_forward_reader=fwd[2], ipv6_forward_writer=fwd[3],
    )
    return jan, store, fwd[4]

def test_recover_own_live_pid_restores_forwarding(tmp_path):
    jan, store, fwd = _own_alive_janitor(tmp_path)
    report = jan.recover()
    assert fwd["ipv4"] == 0
    assert report.forwarding_restored
    assert store.load() is None

def test_flush_own_live_pid_restores_forwarding(tmp_path):
    jan, store, fwd = _own_alive_janitor(tmp_path)
    report = jan.flush()
    assert fwd["ipv4"] == 0
    assert report.forwarding_restored
    assert store.load() is None

def test_flush_live_foreign_pid_refuses_all_removal(tmp_path):
    fw = FakeFirewall()
    janitor, store, fwd = _make_janitor(tmp_path, pid=99999, v4=0, v6=0, firewall=fw)
    fwd["ipv4"] = 1
    report = janitor.flush()
    assert fw.remove_calls == 0
    assert fw.destroy_calls == 0
    assert fwd["ipv4"] == 1, "live foreign owner: forwarding must not be touched"
    assert store.load() is not None, "live foreign owner: marker must remain"
    assert any("alive" in w for w in report.warnings)
    assert report.refused is True

def test_flush_removes_rules_before_restoring_forwarding_then_clears(tmp_path):
    order = []

    class SpyFw(FakeFirewall):
        def remove_owned_rules(self):
            order.append("rules")
        def destroy_owned_sets(self):
            order.append("sets")

    janitor, store, fwd = _make_janitor(tmp_path, pid=12345, v4=0, v6=0, firewall=SpyFw())
    real_restore = janitor._restore_forwarding
    def spy_restore(marker, report):
        order.append("forwarding")
        real_restore(marker, report)
    janitor._restore_forwarding = spy_restore
    real_delete = janitor._delete_tc_root
    def spy_delete(report, *, legacy_allowed):
        order.append("tc_root")
        real_delete(report, legacy_allowed=legacy_allowed)
    janitor._delete_tc_root = spy_delete
    real_clear = janitor.state_store.clear
    def spy_clear():
        order.append("clear")
        real_clear()
    janitor.state_store.clear = spy_clear
    janitor.flush()
    assert order.index("rules") < order.index("forwarding")
    assert order.index("sets") < order.index("forwarding")
    assert order.index("tc_root") < order.index("forwarding")
    assert order.index("forwarding") < order.index("clear")

def test_recover_unknown_v6_never_writes_v6(tmp_path):
    janitor, store, fwd = _make_janitor(tmp_path, pid=12345, v4=1, v6=None)
    v6_writes = []
    janitor._ipv6_forward_writer = lambda v: v6_writes.append(v)
    report = janitor.recover()
    assert v6_writes == [], "unknown v6 original must not be written"
    assert fwd["ipv4"] == 1
    assert any("ipv6" in w.lower() for w in report.warnings)

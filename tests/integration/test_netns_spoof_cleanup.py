"""Integration tests: spoof cleanup + crash recovery (janitor) in real netns.

All tests skip cleanly when the environment lacks root / netns / tools.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from evillimiter.networking.firewall import FirewallSetNames, make_firewall_backend
from evillimiter.networking.host import HostObservation
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.janitor import NetworkJanitor
from evillimiter.networking.policy_model import Direction
from evillimiter.networking.spoof import ARPSpoofer
from evillimiter.networking.state_marker import RuntimeOwnership, RuntimeStateStore
from evillimiter.networking.traffic_control import RootState, TcController

from .netns_harness import (
    GATEWAY_IP,
    VICTIM_IP,
    VICTIM_V6,
    NetnsHarness,
    skip_reason,
)
from .test_netns_scan_block import _mc, _seed_victim, _spoofer

pytestmark = pytest.mark.integration

MARKER_SCHEMA = 1


@pytest.fixture()
def net() -> NetnsHarness:
    reason = skip_reason()
    if reason is not None:
        pytest.skip(reason)
    harness = NetnsHarness()
    harness.__enter__()
    try:
        yield harness
    finally:
        harness.__exit__(None, None, None)


def test_spoof_restore_and_cleanup(net: NetnsHarness) -> None:
    """After spoofer add+stop: real MACs back, forwarding restored, no leftovers."""
    fwd = net.forwarding
    orig_v4, orig_v6 = fwd.read_ipv4(), fwd.read_ipv6()
    spoofer = _spoofer(net)
    spoofer.start()
    reg = HostRegistry(clock=time.time)
    victim = _seed_victim(reg)
    try:
        spoofer.add(victim)
        time.sleep(0.5)
        # During spoofing every table points at the attacker bridge MAC.
        assert net.neigh_lladdr("victim", GATEWAY_IP) == net.mac("attacker")
        assert net.neigh_lladdr("gateway", VICTIM_IP) == net.mac("attacker")
        assert net.neigh_lladdr("gateway", VICTIM_V6) == net.mac("attacker")

        spoofer.stop()
        # Restore frames are sent as part of stop(); poll until the kernels
        # reflect them. Bounded so a never-applied restore still fails.
        restored = (
            ("victim", GATEWAY_IP, net.mac("gateway")),
            ("gateway", VICTIM_IP, net.mac("victim")),
            ("gateway", VICTIM_V6, net.mac("victim")),
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not all(
            net.neigh_lladdr(role, dst) == want for role, dst, want in restored
        ):
            time.sleep(0.5)
        # Neighbour tables restored to the real MACs (restore ARPs / RA sent).
        assert net.neigh_lladdr("victim", GATEWAY_IP) == net.mac("gateway"), (
            f"victim table not restored: {net.neigh_lladdr('victim', GATEWAY_IP)!r}")
        assert net.neigh_lladdr("gateway", VICTIM_IP) == net.mac("victim"), (
            f"gateway v4 table not restored: {net.neigh_lladdr('gateway', VICTIM_IP)!r}")
        assert net.neigh_lladdr("gateway", VICTIM_V6) == net.mac("victim"), (
            f"gateway v6 table not restored: {net.neigh_lladdr('gateway', VICTIM_V6)!r}")

        # Forwarding restored, spoofer idle, no owned rules/sets/qdisc left.
        assert fwd.read_ipv4() == orig_v4, "v4 forwarding not restored"
        assert fwd.read_ipv6() == orig_v6, "v6 iface forwarding not restored"
        status = spoofer.status()
        assert status.running is False and status.hosts == 0
        for name in _all_v2_set_names():
            assert net.ipset_members("attacker", name) == set()
        for tool in ("iptables-save", "ip6tables-save"):
            saved = net.runner("attacker").run([tool], check=True).stdout
            assert "evillimiter-v2" not in saved, f"{tool} still has owned rules"
        qdiscs = net.runner("attacker").run(
            ["tc", "qdisc", "show", "dev", "evlbr"], check=True
        ).stdout
        assert "htb" not in qdiscs, f"owned qdisc left behind: {qdiscs.strip()}"
    finally:
        spoofer.stop()


def _all_v2_set_names() -> list[str]:
    return list(FirewallSetNames().all())


def _legacy_root_present(att) -> bool:
    """True when a legacy htb root on handle 1: exists (the legacy layout)."""
    out = att.run(["tc", "-j", "qdisc", "show", "dev", "evlbr"], check=True).stdout
    for entry in json.loads(out or "[]"):
        if str(entry.get("handle", "")).startswith("1:") and "htb" in str(entry.get("kind", "")):
            return True
    return False


def test_flush_after_simulated_crash(net: NetnsHarness) -> None:
    """Simulated crash: owned rules/sets/qdisc + marker left behind.

    ``janitor.flush`` removes the artifacts, clears the marker and restores
    forwarding; without a marker forwarding is untouched; legacy ``1:`` is
    removed only by flush; a foreign root is never touched.
    """
    import tempfile
    import uuid

    att = net.runner("attacker")
    fwd = net.forwarding
    orig_v4, orig_v6 = fwd.read_ipv4(), fwd.read_ipv6()

    with tempfile.TemporaryDirectory() as td:
        state_dir = Path(td)
        store = RuntimeStateStore(path=state_dir / f"state-{uuid.uuid4().hex[:8]}.json")
        janitor = NetworkJanitor(
            "evlbr", att,
            firewall=make_firewall_backend(att),
            tc=TcController("evlbr", att),
            state_store=store,
            forward_reader=fwd.read_ipv4,
            ipv6_forward_reader=fwd.read_ipv6,
            forward_writer=fwd.write_ipv4,
            ipv6_forward_writer=fwd.write_ipv6,
        )
        fw = janitor.firewall

        # --- simulated crash leftovers ------------------------------------
        fw.ensure_rules()
        att.run(["ipset", "add", fw.set_name(Direction.OUTGOING, 4), VICTIM_IP], check=True)
        att.run(["tc", "qdisc", "add", "dev", "evlbr", "root", "handle", "10:", "htb"],
                check=True)
        assert janitor.owned_root_present()
        marker = RuntimeOwnership(
            schema_version=MARKER_SCHEMA,
            pid=os.getpid(),
            interface="evlbr",
            original_ipv4_forward=orig_v4,
            original_ipv6_iface_forward=orig_v6,
        )
        store.save(marker)
        fwd.write_ipv4(1)
        fwd.write_ipv6(1)

        # --- flush restores everything -------------------------------------
        report = janitor.flush()
        assert report.qdisc_removed
        assert not janitor.owned_root_present(), "owned tc root survived flush"
        assert fwd.read_ipv4() == orig_v4, "v4 forwarding not restored"
        assert fwd.read_ipv6() == orig_v6, "v6 iface forwarding not restored"
        assert store.load() is None, "marker not cleared by flush"
        for name in _all_v2_set_names():
            assert net.ipset_members("attacker", name) == set()
            assert VICTIM_IP not in net.ipset_members("attacker", name)

        # --- no marker -> forwarding untouched, leftovers only reported ----
        report2 = janitor.flush()
        assert report2.forwarding_restored is False
        assert any("no runtime marker" in w for w in report2.warnings)
        assert fwd.read_ipv4() == orig_v4, "flush without marker must not touch forwarding"

        # --- legacy 1: root is removed only by flush -----------------------
        # Legacy tool layout: htb root "1:" with stored default 0x30.
        att.run(["tc", "qdisc", "del", "dev", "evlbr", "root"], check=False)
        att.run(["tc", "qdisc", "add", "dev", "evlbr", "root", "handle", "1:",
                 "htb", "default", "30"], check=True)
        assert _legacy_root_present(att), "failed to plant legacy 1: root"
        # Recovery without a marker must leave the legacy root alone.
        janitor.recover()
        assert _legacy_root_present(att), "recover() must not delete legacy 1:"
        janitor.flush()
        assert not _legacy_root_present(att), "legacy 1: root not removed by flush"

        # --- foreign root qdisc is never touched ---------------------------
        att.run(["tc", "qdisc", "add", "dev", "evlbr", "root", "handle", "99:",
                 "htb", "default", "5"], check=True)
        janitor.flush()
        out = att.run(["tc", "qdisc", "show", "dev", "evlbr"], check=True).stdout
        assert "99:" in out, "foreign root 99: must survive flush"
        att.run(["tc", "qdisc", "del", "dev", "evlbr", "root"], check=True)

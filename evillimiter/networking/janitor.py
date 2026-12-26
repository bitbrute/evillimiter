"""Network janitor: owned-state recovery and explicit flush.

``NetworkJanitor`` performs two operations:

* ``recover()`` -- called at startup.  Reads the runtime marker left by a
  previous (crashed or killed) run and restores the kernel state.  When no
  marker exists the forwarding values are **not** touched; leftover owned
  artifacts are reported as warnings.

* ``flush()`` -- called by ``--flush``.  Removes owned v2 rules/sets, the
  owned tc root ``10:`` (only when probed as OWNED), the legacy tc root
  ``1:`` (only when probed as LEGACY), and the legacy ``evillimiter_blocked``
  rule + set.  Forwarding is restored only when a marker exists and the
  recorded pid is dead.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

from evillimiter.networking.errors import CommandResult
from evillimiter.networking.state_marker import RuntimeOwnership, RuntimeStateStore

log = logging.getLogger(__name__)

# Exact legacy iptables rule left by the old limiter (v1).
#   iptables -t filter -A FORWARD -m set --match-set evillimiter_blocked dst \
#     -j REJECT --reject-with icmp-port-unreachable
LEGACY_SET_NAME = "evillimiter_blocked"
LEGACY_RULE: tuple[str, ...] = (
    "iptables", "-t", "filter", "-C", "FORWARD",
    "-m", "set", "--match-set", LEGACY_SET_NAME, "dst",
    "-j", "REJECT", "--reject-with", "icmp-port-unreachable",
)
LEGACY_RULE_DELETE: tuple[str, ...] = (
    "iptables", "-t", "filter", "-D", "FORWARD",
    "-m", "set", "--match-set", LEGACY_SET_NAME, "dst",
    "-j", "REJECT", "--reject-with", "icmp-port-unreachable",
)


@dataclass
class FlushReport:
    """Result of a janitor ``recover()`` or ``flush()`` call."""

    removed_rules: List[str] = field(default_factory=list)
    destroyed_sets: List[str] = field(default_factory=list)
    qdisc_removed: bool = False
    legacy_qdisc_removed: bool = False
    forwarding_restored: bool = False
    refused: bool = False
    warnings: List[str] = field(default_factory=list)


class NetworkJanitor:
    """Recover or flush kernel state owned by evillimiter.

    Parameters
    ----------
    interface:
        Network interface name (e.g. ``eth0``).
    runner:
        A ``CommandRunner`` (or test double) used to execute kernel commands.
    firewall:
        Optional ``FirewallBackend`` for removing owned v2 rules/sets.  When
        omitted the firewall cleanup is skipped.
    tc:
        Optional ``TcController`` for probing and deleting the tc root.  When
        omitted, tc operations are skipped.
    state_store:
        Optional ``RuntimeStateStore``.  Defaults to the system path.
    forward_reader:
        Injectable function that returns the current ``ip_forward`` value as
        an int.  Defaults to reading ``/proc/sys/net/ipv4/ip_forward``.
    ipv6_forward_reader:
        Injectable function that returns the current per-interface IPv6
        forwarding value as an int.  Defaults to reading
        ``/proc/sys/net/ipv6/conf/<iface>/forwarding``.
    forward_writer:
        Injectable function that writes the ``ip_forward`` value.  Defaults
        to writing ``/proc/sys/net/ipv4/ip_forward``.
    ipv6_forward_writer:
        Injectable function that writes the per-interface IPv6 forwarding
        value.  Defaults to writing
        ``/proc/sys/net/ipv6/conf/<iface>/forwarding``.
    """

    def __init__(
        self,
        interface: str,
        runner,
        *,
        firewall=None,
        tc=None,
        state_store: Optional[RuntimeStateStore] = None,
        forward_reader: Optional[Callable[[], int]] = None,
        ipv6_forward_reader: Optional[Callable[[], int]] = None,
        forward_writer: Optional[Callable[[int], None]] = None,
        ipv6_forward_writer: Optional[Callable[[int], None]] = None,
    ) -> None:
        self.interface = interface
        self.runner = runner
        self.firewall = firewall
        self.tc = tc
        self.state_store = state_store or RuntimeStateStore()
        self._forward_reader = forward_reader or _read_ipv4_forward
        self._ipv6_forward_reader = (
            ipv6_forward_reader or _make_ipv6_reader(interface)
        )
        self._forward_writer = forward_writer or _write_ipv4_forward
        self._ipv6_forward_writer = (
            ipv6_forward_writer or _make_ipv6_writer(interface)
        )

    # -- public API -------------------------------------------------------

    def recover(self) -> FlushReport:
        """Recover kernel state from a previous run.

        * Marker for a **different** interface → refuse, name the recorded
          interface.
        * Marker for **this** interface + live pid → refuse.
        * Marker for **this** interface + dead pid → restore forwarding,
          remove owned rules/sets, delete tc root if OWNED, clear marker.
        * **No marker** → do not touch forwarding; report leftover owned
          artifacts as warnings.
        """
        report = FlushReport()
        marker = self.state_store.load()

        if marker is not None:
            if marker.interface != self.interface:
                msg = (
                    f"runtime marker exists for interface {marker.interface!r}, "
                    f"not {self.interface!r}; refusing to recover"
                )
                report.refused = True
                report.warnings.append(msg)
                log.warning(msg)
                return report

            if marker.pid != os.getpid() and self.state_store.is_pid_alive(marker.pid):
                msg = (
                    f"runtime marker pid {marker.pid} is still alive on "
                    f"{self.interface}; refusing to recover"
                )
                report.refused = True
                report.warnings.append(msg)
                log.warning(msg)
                return report

            # Dead pid: full recovery.
            self._restore_forwarding(marker, report)
            self._remove_owned_rules(report)
            self._remove_owned_sets(report)
            self._delete_tc_root(report, legacy_allowed=False)
            self.state_store.clear()
            return report

        # No marker: do not touch forwarding, report leftovers.
        self._report_leftovers(report)
        return report

    def flush(self) -> FlushReport:
        """Explicit cleanup: remove owned and legacy artifacts.

        Order: owned rules/sets and tc root first, then forwarding restore,
        then marker clear.  A marker held by a live foreign pid refuses the
        whole flush (nothing deleted).  Our own pid, or a dead pid, proceeds.
        No marker -> forwarding untouched with a warning.
        """
        report = FlushReport()
        marker = self.state_store.load()
        restore_marker = None

        if marker is not None:
            if marker.interface != self.interface:
                msg = (
                    f"runtime marker exists for interface {marker.interface!r}, "
                    f"not {self.interface!r}; refusing to flush"
                )
                report.refused = True
                report.warnings.append(msg)
                log.warning(msg)
                return report

            if marker.pid != os.getpid() and self.state_store.is_pid_alive(marker.pid):
                msg = (
                    f"runtime marker pid {marker.pid} is still alive on "
                    f"{self.interface}; refusing to flush"
                )
                report.refused = True
                report.warnings.append(msg)
                log.warning(msg)
                return report

            restore_marker = marker
        else:
            report.warnings.append(
                "no runtime marker found; forwarding state untouched"
            )

        self._remove_owned_rules(report)
        self._remove_owned_sets(report)
        self._delete_tc_root(report, legacy_allowed=True)
        self._remove_legacy_rule_and_set(report)

        if restore_marker is not None:
            self._restore_forwarding(restore_marker, report)
            self.state_store.clear()

        return report

    def owned_root_present(self) -> bool:
        """Return True when the tc root is probed as OWNED."""
        if self.tc is None:
            return False
        try:
            from evillimiter.networking.traffic_control import RootState
            return self.tc.probe_root() is RootState.OWNED
        except Exception:
            return False

    # -- internals --------------------------------------------------------

    def _restore_forwarding(self, marker: RuntimeOwnership, report: FlushReport) -> None:
        try:
            self._forward_writer(marker.original_ipv4_forward)
            if marker.original_ipv6_iface_forward is None:
                # Unknown original v6 value: never write a sentinel back.
                report.warnings.append(
                    "ipv6 original forwarding unknown; left kernel value untouched"
                )
            else:
                self._ipv6_forward_writer(marker.original_ipv6_iface_forward)
            report.forwarding_restored = True
            log.info(
                "restored forwarding: ipv4=%d ipv6=%s",
                marker.original_ipv4_forward,
                marker.original_ipv6_iface_forward,
            )
        except OSError as exc:
            report.warnings.append(f"failed to restore forwarding: {exc}")
            log.warning("failed to restore forwarding: %s", exc)

    def _remove_owned_rules(self, report: FlushReport) -> None:
        if self.firewall is None:
            return
        try:
            self.firewall.remove_owned_rules()
            report.removed_rules.append("owned v2 rules")
        except Exception as exc:
            report.warnings.append(f"failed to remove owned rules: {exc}")
            log.warning("failed to remove owned rules: %s", exc)

    def _remove_owned_sets(self, report: FlushReport) -> None:
        if self.firewall is None:
            return
        try:
            self.firewall.destroy_owned_sets()
            report.destroyed_sets.append("owned v2 sets")
        except Exception as exc:
            report.warnings.append(f"failed to destroy owned sets: {exc}")
            log.warning("failed to destroy owned sets: %s", exc)

    def _delete_tc_root(self, report: FlushReport, *, legacy_allowed: bool) -> None:
        if self.tc is None:
            return
        try:
            state = self.tc.probe_root()
            from evillimiter.networking.traffic_control import RootState

            if state is RootState.OWNED:
                self.tc.cleanup_owned()
                report.qdisc_removed = True
            elif legacy_allowed and state is RootState.LEGACY:
                if self.tc.remove_legacy_root():
                    report.legacy_qdisc_removed = True
            # FOREIGN or ABSENT: do nothing.
        except Exception as exc:
            report.warnings.append(f"tc cleanup failed: {exc}")
            log.warning("tc cleanup failed: %s", exc)

    def _remove_legacy_rule_and_set(self, report: FlushReport) -> None:
        """Remove the legacy ``evillimiter_blocked`` rule only after -C confirms
        the exact spec, then destroy the legacy set."""
        check = self.runner.run(LEGACY_RULE, root=True)
        if check.ok:
            # Rule exists with the exact legacy spec; delete it.
            result = self.runner.run(LEGACY_RULE_DELETE, root=True)
            if result.ok:
                report.removed_rules.append(f"legacy {LEGACY_SET_NAME} rule")
            else:
                report.warnings.append(
                    f"failed to delete legacy {LEGACY_SET_NAME} rule: "
                    f"{result.stderr.strip()}"
                )
        else:
            # Rule not present or -C itself failed (tool missing): no action.
            if check.returncode != 0 and not any(
                    m in check.stderr for m in ("does not exist", "does a matching rule exist")):
                # Non-zero rc but not the expected "does not exist" message
                # means something went wrong (e.g. tool missing).
                report.warnings.append(
                    f"cannot check legacy {LEGACY_SET_NAME} rule: "
                    f"{check.stderr.strip() or check.returncode}"
                )

        destroy = self.runner.run(
            ["ipset", "destroy", LEGACY_SET_NAME], root=True,
        )
        if destroy.ok:
            report.destroyed_sets.append(f"legacy {LEGACY_SET_NAME} set")
        else:
            stderr = (destroy.stderr or "").strip()
            if "does not exist" not in stderr.lower() and "does not exist" not in stderr:
                report.warnings.append(
                    f"failed to destroy legacy {LEGACY_SET_NAME} set: {stderr or destroy.returncode}"
                )

    def _report_leftovers(self, report: FlushReport) -> None:
        """When no marker exists, warn about leftover owned artifacts
        without deleting them (that is what ``--flush`` is for)."""
        if self.firewall is not None:
            try:
                rules = self.firewall.list_owned_rules()
                if rules:
                    report.warnings.append(
                        f"leftover owned rules detected ({len(rules)} specs); "
                        f"run --flush to remove them"
                    )
            except Exception:
                pass
        if self.tc is not None and self.owned_root_present():
            report.warnings.append(
                "leftover owned tc root 10: detected; run --flush to remove it"
            )


# -- injectable forwarding helpers -------------------------------------------

def _read_ipv4_forward() -> int:
    with open("/proc/sys/net/ipv4/ip_forward", "r") as f:
        return int(f.read().strip())


def _write_ipv4_forward(value: int) -> None:
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write(str(value))


def _make_ipv6_reader(interface: str):
    path = f"/proc/sys/net/ipv6/conf/{interface}/forwarding"
    def _read() -> int:
        with open(path, "r") as f:
            return int(f.read().strip())
    return _read


def _make_ipv6_writer(interface: str):
    path = f"/proc/sys/net/ipv6/conf/{interface}/forwarding"
    def _write(value: int) -> None:
        with open(path, "w") as f:
            f.write(str(value))
    return _write

"""Centralized builders for tc/iptables command strings.

This module keeps the shell command templates in one place so the rest of the
codebase can request a rule instead of re-assembling the same string in several
functions.
"""

from typing import List
import shutil


# Resolve binary paths lazily at import time without importing other project
# modules to avoid circular imports (do not import evillimiter.common.globals here).
def _locate_bin(name: str, fallbacks=None) -> str:
    path = shutil.which(name)
    if path:
        return path
    if fallbacks:
        for p in fallbacks:
            try:
                # simple existence check
                with open(p, "rb"):
                    return p
            except Exception:
                continue
    # final fallback to the plain name so shell can resolve via PATH at runtime
    return name


# Common binaries used by rule builders
BIN_IPTABLES = _locate_bin("iptables", ["/sbin/iptables", "/usr/sbin/iptables"])
BIN_TC = _locate_bin("tc", ["/sbin/tc", "/usr/sbin/tc"])


class RuleGenerator:
    """Single source of truth for command string assembly."""

    @staticmethod
    def _address_flag(direction: str) -> str:
        if direction not in ("src", "dst"):
            raise ValueError("direction must be 'src' or 'dst'")
        return "-s" if direction == "src" else "-d"

    @staticmethod
    def forward_reject(action: str, ip: str, direction: str, protocol: str) -> str:
        reject_with = "tcp-reset" if protocol == "tcp" else "icmp-port-unreachable"
        return (
            f"{BIN_IPTABLES} -t filter {action} FORWARD "
            f"{RuleGenerator._address_flag(direction)} {ip} "
            f"-p {protocol} -j REJECT --reject-with {reject_with}"
        )

    @staticmethod
    def forward_reject_rules(action: str, ip: str, direction: str) -> List[str]:
        return [
            RuleGenerator.forward_reject(action, ip, direction, "tcp"),
            RuleGenerator.forward_reject(action, ip, direction, "udp"),
            RuleGenerator.forward_reject(action, ip, direction, "icmp"),
        ]

    @staticmethod
    def forward_drop(action: str, ip: str, direction: str) -> str:
        return (
            f"{BIN_IPTABLES} -t filter {action} FORWARD "
            f"{RuleGenerator._address_flag(direction)} {ip} -j DROP"
        )

    @staticmethod
    def mark_rule(
        action: str, table: str, chain: str, ip: str, mark: int, direction: str
    ) -> str:
        return (
            f"{BIN_IPTABLES} -t {table} {action} {chain} "
            f"{RuleGenerator._address_flag(direction)} {ip} -j MARK --set-mark {mark}"
        )

    @staticmethod
    def set_match_reject(
        action: str, set_name: str, match_direction: str = "dst"
    ) -> str:
        return (
            f"{BIN_IPTABLES} -t filter {action} FORWARD -m set --match-set {set_name} "
            f"{match_direction} -j REJECT --reject-with icmp-port-unreachable"
        )

    @staticmethod
    def notrack_rule(action: str, mac_address: str) -> str:
        return (
            f"{BIN_IPTABLES} -t raw {action} PREROUTING -m mac --mac-source {mac_address} "
            "-j CT --notrack"
        )

    @staticmethod
    def tc_class_add(interface: str, class_id: int, rate: str, burst: str) -> str:
        return (
            f"{BIN_TC} class add dev {interface} parent 1:0 classid 1:{class_id} "
            f"htb rate {rate} burst {burst}"
        )

    @staticmethod
    def tc_class_del(interface: str, class_id: int) -> str:
        return f"{BIN_TC} class del dev {interface} parent 1:0 classid 1:{class_id}"

    @staticmethod
    def tc_filter_add(interface: str, prio: int, handle: int, flowid: int) -> str:
        return (
            f"{BIN_TC} filter add dev {interface} parent 1:0 protocol ip prio {prio} "
            f"handle {handle} fw flowid 1:{flowid}"
        )

    @staticmethod
    def tc_filter_del(interface: str, prio: int) -> str:
        return f"{BIN_TC} filter del dev {interface} parent 1:0 prio {prio}"

    @staticmethod
    def tc_netem_add(
        interface: str,
        parent: str,
        handle: int,
        delay_ms: int,
        jitter_ms: int,
        loss_pct: int = 0,
    ) -> str:
        cmd = (
            f"{BIN_TC} qdisc add dev {interface} parent {parent} "
            f"handle {handle}: netem delay {delay_ms}ms {jitter_ms}ms"
        )
        if loss_pct > 0:
            cmd += f" loss {loss_pct}%"
        return cmd

    @staticmethod
    def tc_qdisc_root_add(interface: str) -> str:
        return f"{BIN_TC} qdisc add dev {interface} root handle 1:0 htb"

    @staticmethod
    def tc_qdisc_root_del(interface: str) -> str:
        return f"{BIN_TC} qdisc del dev {interface} root"

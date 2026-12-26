"""Argv builders for iptables/ip6tables and tc.

Every builder returns ``list[str]`` for ``CommandRunner.run``. No shell strings.
Owned mangle marks carry the ``evillimiter-v2`` comment; tc root is handle ``10:``.
"""

from __future__ import annotations

from typing import List

COMMENT = "evillimiter-v2"
ROOT_HANDLE = "10:"
DEFAULT_CLASS_ID = 30
IPV6_PRIO_OFFSET = 1000


class RuleGenerator:
    """Single source of argv assembly for firewall marks and tc objects."""

    @staticmethod
    def iptables_mark(
        action: str,
        table: str,
        chain: str,
        address: str,
        mark: int,
        match_flag: str,
        family: int = 4,
    ) -> List[str]:
        binary = "ip6tables" if family == 6 else "iptables"
        return [
            binary, "-t", table, action, chain, match_flag, address,
            "-m", "comment", "--comment", COMMENT,
            "-j", "MARK", "--set-mark", f"0x{mark:x}",
        ]

    @staticmethod
    def tc_root_add(interface: str) -> List[str]:
        return [
            "tc", "qdisc", "add", "dev", interface, "root",
            "handle", ROOT_HANDLE, "htb", "default", str(DEFAULT_CLASS_ID),
        ]

    @staticmethod
    def tc_root_del(interface: str) -> List[str]:
        return ["tc", "qdisc", "del", "dev", interface, "root"]

    @staticmethod
    def tc_default_class_add(
        interface: str, class_id: int = DEFAULT_CLASS_ID, rate: str = "100gbit"
    ) -> List[str]:
        return [
            "tc", "class", "add", "dev", interface, "parent", ROOT_HANDLE,
            "classid", f"10:{class_id}", "htb", "rate", rate, "ceil", rate,
        ]

    @staticmethod
    def tc_class_add(interface: str, class_id: int, rate: str, burst_bytes: int) -> List[str]:
        return [
            "tc", "class", "add", "dev", interface, "parent", "10:0",
            "classid", f"10:{class_id}", "htb",
            "rate", rate, "ceil", rate, "burst", str(burst_bytes),
        ]

    @staticmethod
    def tc_class_del(interface: str, class_id: int) -> List[str]:
        return [
            "tc", "class", "del", "dev", interface, "parent", "10:0",
            "classid", f"10:{class_id}",
        ]

    @staticmethod
    def filter_prio(limit_id: int, family: int = 4) -> int:
        # tc rejects two protocols on one prio, so IPv6 gets its own prio band.
        return limit_id + (IPV6_PRIO_OFFSET if family == 6 else 0)

    @staticmethod
    def tc_filter_add(interface: str, limit_id: int, family: int) -> List[str]:
        protocol = "ipv6" if family == 6 else "ip"
        prio = RuleGenerator.filter_prio(limit_id, family)
        return [
            "tc", "filter", "add", "dev", interface, "parent", "10:0",
            "protocol", protocol, "prio", str(prio),
            "handle", f"{limit_id:x}", "fw", "flowid", f"10:{limit_id}",
        ]

    @staticmethod
    def tc_filter_del(interface: str, limit_id: int, family: int = 4) -> List[str]:
        prio = RuleGenerator.filter_prio(limit_id, family)
        return ["tc", "filter", "del", "dev", interface, "parent", "10:0", "prio", str(prio)]

    @staticmethod
    def tc_netem_add(
        interface: str, class_id: int, delay_ms: int, jitter_ms: int, loss_pct: int
    ) -> List[str]:
        return [
            "tc", "qdisc", "add", "dev", interface, "parent", f"10:{class_id}",
            "handle", f"{1000 + class_id}:", "netem",
            "delay", f"{delay_ms}ms", f"{jitter_ms}ms", "loss", f"{loss_pct}%",
        ]

    @staticmethod
    def tc_qdisc_del(interface: str, handle: str) -> List[str]:
        return ["tc", "qdisc", "del", "dev", interface, "handle", handle]

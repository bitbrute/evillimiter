"""Argv builders: every rule is a list[str], never a shell string."""

from __future__ import annotations

from evillimiter.networking.rule_generator import RuleGenerator as RG


def test_iptables_mark_upload_v4_exact_argv():
    assert RG.iptables_mark("-A", "mangle", "POSTROUTING", "10.0.0.5", 1, "-s") == [
        "iptables", "-t", "mangle", "-A", "POSTROUTING", "-s", "10.0.0.5",
        "-m", "comment", "--comment", "evillimiter-v2",
        "-j", "MARK", "--set-mark", "0x1",
    ]


def test_iptables_mark_download_v6_uses_ip6tables_and_hex_mark():
    assert RG.iptables_mark("-D", "mangle", "PREROUTING", "fd00::5", 255, "-d", family=6) == [
        "ip6tables", "-t", "mangle", "-D", "PREROUTING", "-d", "fd00::5",
        "-m", "comment", "--comment", "evillimiter-v2",
        "-j", "MARK", "--set-mark", "0xff",
    ]


def test_tc_root_add_and_del_exact_argv():
    assert RG.tc_root_add("eth0") == [
        "tc", "qdisc", "add", "dev", "eth0", "root", "handle", "10:", "htb", "default", "30",
    ]
    assert RG.tc_root_del("eth0") == ["tc", "qdisc", "del", "dev", "eth0", "root"]


def test_tc_default_class_add_exact_argv():
    assert RG.tc_default_class_add("eth0") == [
        "tc", "class", "add", "dev", "eth0", "parent", "10:", "classid", "10:30",
        "htb", "rate", "100gbit", "ceil", "100gbit",
    ]


def test_tc_class_add_and_del_exact_argv():
    assert RG.tc_class_add("eth0", 1, "2mbit", 2500) == [
        "tc", "class", "add", "dev", "eth0", "parent", "10:0", "classid", "10:1",
        "htb", "rate", "2mbit", "ceil", "2mbit", "burst", "2500",
    ]
    assert RG.tc_class_del("eth0", 1) == [
        "tc", "class", "del", "dev", "eth0", "parent", "10:0", "classid", "10:1",
    ]


def test_tc_filter_add_per_family_uses_hex_handle():
    assert RG.tc_filter_add("eth0", 1, 4) == [
        "tc", "filter", "add", "dev", "eth0", "parent", "10:0", "protocol", "ip",
        "prio", "1", "handle", "1", "fw", "flowid", "10:1",
    ]
    assert RG.tc_filter_add("eth0", 255, 6) == [
        "tc", "filter", "add", "dev", "eth0", "parent", "10:0", "protocol", "ipv6",
        "prio", "1255", "handle", "ff", "fw", "flowid", "10:255",
    ]


def test_tc_filter_del_targets_family_prio():
    assert RG.tc_filter_del("eth0", 2) == [
        "tc", "filter", "del", "dev", "eth0", "parent", "10:0", "prio", "2",
    ]
    assert RG.tc_filter_del("eth0", 2, family=6)[-1] == "1002"


def test_tc_netem_add_and_qdisc_del_exact_argv():
    assert RG.tc_netem_add("eth0", 1, 50, 25, 2) == [
        "tc", "qdisc", "add", "dev", "eth0", "parent", "10:1", "handle", "1001:",
        "netem", "delay", "50ms", "25ms", "loss", "2%",
    ]
    assert RG.tc_netem_add("eth0", 999, 50, 25, 2)[8] == "1999:"
    assert RG.tc_qdisc_del("eth0", "1001:") == [
        "tc", "qdisc", "del", "dev", "eth0", "handle", "1001:",
    ]


def test_every_builder_returns_plain_argv_list_without_shell_strings():
    builders = [
        RG.tc_root_add("eth0"),
        RG.tc_root_del("eth0"),
        RG.tc_default_class_add("eth0"),
        RG.tc_class_add("eth0", 1, "1mbit", 1600),
        RG.tc_class_del("eth0", 1),
        RG.tc_filter_add("eth0", 1, 4),
        RG.tc_filter_del("eth0", 1),
        RG.tc_netem_add("eth0", 1, 1, 1, 1),
        RG.tc_qdisc_del("eth0", "1001:"),
        RG.iptables_mark("-A", "mangle", "PREROUTING", "10.0.0.5", 1, "-d"),
    ]
    for argv in builders:
        assert isinstance(argv, list)
        assert all(isinstance(part, str) and " " not in part for part in argv)

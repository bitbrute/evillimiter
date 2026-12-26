"""Linux network-namespace harness for evillimiter integration tests.

Topology (one L2 segment bridged inside the attacker namespace):

    victim ns  eth0 (evic) ──veth── avic ─┐
                                          bridge evlbr  (attacker ns)
    gateway ns egw  (10.77.0.1) ─veth── agw ─┘        10.77.0.2, ip_forward=1

Victim/gateway traffic only crosses the attacker (and so the FORWARD-chain
firewall rules) once ARP/NDP spoofing has redirected it to the attacker MAC.

Every kernel command runs as ``ip netns exec <ns> <argv>`` through
``CommandRunner``-derived runners. No shell strings. Raw AF_PACKET sockets are
created in the attacker namespace by switching the calling thread's netns.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from typing import Optional

from evillimiter.networking.command_runner import CommandRunner

REQUIRED_TOOLS = ("ip", "tc", "ipset", "iptables", "ip6tables")
ROLES = ("attacker", "gateway", "victim")

BRIDGE = "evlbr"          # attacker-side L2 segment; attacker's own interface
ATTACKER_MAC = "02:ee:00:00:00:02"
GATEWAY_MAC = "02:aa:bb:cc:dd:01"
VICTIM_MAC = "02:aa:bb:cc:dd:ee"
GATEWAY_IP = "10.77.0.1"
ATTACKER_IP = "10.77.0.2"
VICTIM_IP = "10.77.0.10"
GATEWAY_V6 = "fd77::1"
ATTACKER_V6 = "fd77::2"
VICTIM_V6 = "fd77::10"
PREFIX4 = 24
PREFIX6 = 64

_V6_OF = {"gateway": GATEWAY_V6, "victim": VICTIM_V6}
_IFACE = {"gateway": "egw", "victim": "evic"}   # ends living in their own ns
_PEER = {"gateway": "agw", "victim": "avic"}    # ends enslaved to the bridge


def skip_reason() -> Optional[str]:
    """Why integration tests cannot run here, or None when they can."""
    if not hasattr(os, "setns"):
        return "integration tests need Python >= 3.12 (os.setns)"
    if os.geteuid() != 0:
        return "integration tests need root (run with sudo); euid is not 0"
    missing = [tool for tool in REQUIRED_TOOLS if shutil.which(tool) is None]
    if missing:
        return f"integration tests need missing tools: {', '.join(missing)}"
    probe = subprocess.run(
        ["ip", "netns", "list"], capture_output=True, text=True, timeout=10, check=False
    )
    if probe.returncode != 0:
        return f"'ip netns' unavailable: {probe.stderr.strip() or probe.returncode}"
    return None


class NetnsRunner(CommandRunner):
    """CommandRunner that executes every argv inside one namespace."""

    def __init__(self, namespace: str) -> None:
        super().__init__()
        self.namespace = namespace

    def run(self, argv, *, root=True, input_text=None, timeout=10.0, check=False):
        return super().run(
            ["ip", "netns", "exec", self.namespace, *argv],
            root=root, input_text=input_text, timeout=timeout, check=check,
        )


class NetnsForwarding:
    """Read/write the v4 and per-interface v6 forwarding sysctls in the attacker ns.

    Same method names as ``ForwardingIO`` so it can be passed to NetworkRuntime.
    """

    def __init__(self, runner: NetnsRunner) -> None:
        self._runner = runner
        self._v6_key = f"net.ipv6.conf.{BRIDGE}.forwarding"

    def _get(self, key: str) -> int:
        return int(self._runner.run(["sysctl", "-n", key], check=True).stdout.strip())

    def _set(self, key: str, value: int) -> None:
        self._runner.run(["sysctl", "-q", "-w", f"{key}={value}"], check=True)

    def read_ipv4(self) -> int:
        return self._get("net.ipv4.ip_forward")

    def write_ipv4(self, value: int) -> None:
        self._set("net.ipv4.ip_forward", value)

    def read_ipv6(self) -> int:
        return self._get(self._v6_key)

    def write_ipv6(self, value: int) -> None:
        self._set(self._v6_key, value)


_RECV_CODE = (
    "import socket,sys\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
    "s.bind(('0.0.0.0',int(sys.argv[1])));s.settimeout(float(sys.argv[2]))\n"
    "try:\n"
    "    s.recvfrom(64);print('got')\n"
    "except OSError:\n"
    "    pass\n"
)
_SEND6_CODE = (
    "import socket,sys\n"
    "s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)\n"
    "for _ in range(3):\n"
    "    s.sendto(b'evl',(sys.argv[1],int(sys.argv[2]),0,0))\n"
)
_SEND_CODE = (
    "import socket,sys\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
    "for _ in range(3):\n"
    "    s.sendto(b'evl',(sys.argv[1],int(sys.argv[2])))\n"
)


class NetnsHarness:
    """Create attacker/gateway/victim namespaces; always delete them on exit."""

    def __init__(self) -> None:
        self.pid = os.getpid()
        self.names = {role: f"evl-{self.pid}-{role}" for role in ROLES}
        self._created: list[str] = []
        self._runners = {role: NetnsRunner(self.names[role]) for role in ROLES}

    # -- lifecycle --------------------------------------------------------

    def __enter__(self) -> "NetnsHarness":
        self._teardown()  # drop leftovers from an earlier crashed run with this pid
        try:
            self._build()
        except BaseException:
            self._teardown()
            raise
        return self

    def __exit__(self, *exc_info) -> None:
        self._teardown()

    def _build(self) -> None:
        for role in ROLES:
            subprocess.run(["ip", "netns", "add", self.names[role]],
                           check=True, capture_output=True, text=True, timeout=15)
            self._created.append(self.names[role])
        att = self.runner("attacker")
        att.run(["ip", "link", "add", BRIDGE, "type", "bridge"], check=True)
        att.run(["ip", "link", "set", BRIDGE, "address", ATTACKER_MAC], check=True)
        att.run(["ip", "link", "set", BRIDGE, "up"], check=True)
        for role in ("gateway", "victim"):
            att.run(["ip", "link", "add", _PEER[role], "type", "veth",
                     "peer", "name", _IFACE[role]], check=True)
            att.run(["ip", "link", "set", _IFACE[role], "netns", self.names[role]], check=True)
            att.run(["ip", "link", "set", _PEER[role], "master", BRIDGE], check=True)
            att.run(["ip", "link", "set", _PEER[role], "up"], check=True)
        for role in ROLES:
            r = self.runner(role)
            r.run(["ip", "link", "set", "lo", "up"], check=True)
            r.run(["sysctl", "-q", "-w", "net.ipv6.conf.all.dad_transmits=0"], check=True)
        att.run(["ip", "addr", "add", f"{ATTACKER_IP}/{PREFIX4}", "dev", BRIDGE], check=True)
        att.run(["ip", "-6", "addr", "add", f"{ATTACKER_V6}/{PREFIX6}", "dev", BRIDGE,
                 "nodad"], check=True)
        att.run(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], check=True)
        att.run(["sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0"], check=True)
        att.run(["sysctl", "-q", "-w", f"net.ipv6.conf.{BRIDGE}.forwarding=1"], check=True)

        gw = self.runner("gateway")
        gw.run(["ip", "link", "set", _IFACE["gateway"], "up"], check=True)
        gw.run(["ip", "addr", "add", f"{GATEWAY_IP}/{PREFIX4}", "dev", _IFACE["gateway"]], check=True)
        gw.run(["ip", "-6", "addr", "add", f"{GATEWAY_V6}/{PREFIX6}", "dev", _IFACE["gateway"],
                "nodad"], check=True)

        vic = self.runner("victim")
        gw.run(["ip", "link", "set", _IFACE["gateway"], "address", GATEWAY_MAC], check=True)
        vic.run(["ip", "link", "set", _IFACE["victim"], "address", VICTIM_MAC], check=True)
        vic.run(["ip", "link", "set", _IFACE["victim"], "up"], check=True)
        vic.run(["ip", "addr", "add", f"{VICTIM_IP}/{PREFIX4}", "dev", _IFACE["victim"]], check=True)
        vic.run(["ip", "-6", "addr", "add", f"{VICTIM_V6}/{PREFIX6}", "dev", _IFACE["victim"],
                 "nodad"], check=True)
        vic.run(["ip", "route", "add", "default", "via", GATEWAY_IP], check=True)
        self._warm_neighbors()
        vic.run(["ip", "-6", "route", "add", "default", "via", GATEWAY_V6,
                 "dev", _IFACE["victim"]], check=True)

    def _warm_neighbors(self) -> None:
        """Seed victim<->gateway ARP entries. Linux only updates existing entries,
        so a spoofed reply is ignored until real traffic has created them."""
        for src, dst in (("victim", "gateway"), ("gateway", "victim")):
            self.runner(src).run([sys.executable, "-c", _SEND_CODE, self.ip4(dst), "9"],
                                 root=False, timeout=10)
            self.runner(src).run([sys.executable, "-c", _SEND6_CODE,
                                  _V6_OF[dst], "9"], root=False, timeout=10)
        time.sleep(1.0)

    def _teardown(self) -> None:
        """Delete every namespace created by this harness, even after failures."""
        errors = []
        for name in reversed(self._created or [self.names[r] for r in ROLES]):
            try:
                subprocess.run(["ip", "netns", "del", name], check=False,
                               capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.SubprocessError) as exc:  # keep deleting others
                errors.append(f"{name}: {exc}")
        self._created.clear()
        if errors:
            raise RuntimeError("netns teardown failed: " + "; ".join(errors))

    # -- accessors --------------------------------------------------------

    def runner(self, role: str) -> NetnsRunner:
        return self._runners[role]

    @staticmethod
    def iface(role: str) -> str:
        return BRIDGE if role == "attacker" else _IFACE[role]

    @staticmethod
    def ip4(role: str) -> str:
        return {"attacker": ATTACKER_IP, "gateway": GATEWAY_IP, "victim": VICTIM_IP}[role]

    @staticmethod
    def ip6(role: str) -> str:
        return {"attacker": ATTACKER_V6, "gateway": GATEWAY_V6, "victim": VICTIM_V6}[role]

    def link_local(self, role: str, timeout: float = 5.0) -> str:
        """Kernel-assigned fe80:: address of the role's interface."""
        deadline = time.monotonic() + timeout
        while True:
            out = self.runner(role).run(
                ["ip", "-6", "-j", "addr", "show", "dev", self.iface(role), "scope", "link"],
                check=True,
            ).stdout
            for entry in json.loads(out or "[]"):
                for info in entry.get("addr_info", []):
                    if info.get("local") and "tentative" not in info.get("flags", []):
                        return info["local"]
            if time.monotonic() > deadline:
                raise RuntimeError(f"no link-local IPv6 on {role} {self.iface(role)}")
            time.sleep(0.1)

    def mac(self, role: str) -> str:
        out = self.runner(role).run(
            ["ip", "-j", "link", "show", "dev", self.iface(role)], check=True
        ).stdout
        return json.loads(out)[0]["address"].lower()

    @property
    def forwarding(self) -> NetnsForwarding:
        return NetnsForwarding(self.runner("attacker"))

    # -- kernel-state readers ----------------------------------------------

    def ipset_members(self, role: str, set_name: str) -> set[str]:
        """Members of an ipset in the role's namespace ('' set when absent)."""
        result = self.runner(role).run(["ipset", "list", set_name], check=False)
        if not result.ok:
            return set()
        members: set[str] = set()
        in_members = False
        for line in result.stdout.splitlines():
            if line.startswith("Members:"):
                in_members = True
                continue
            if in_members and line.strip():
                members.add(line.split()[0])
        return members

    def neigh_lladdr(self, role: str, dst: str) -> str:
        """lladdr that `role` currently has for `dst` ('' when no entry)."""
        out = self.runner(role).run(["ip", "-j", "neigh", "show", dst], check=True).stdout
        for entry in json.loads(out or "[]"):
            if entry.get("dst") == dst:
                return entry.get("lladdr", "")
        return ""

    def udp_delivered(self, src: str, dst: str, port: int, timeout: float = 2.0) -> bool:
        """One-way UDP probe src -> dst (role names). True when dst receives it.

        One-way on purpose: directional blocks must be observable per direction.
        """
        receiver = subprocess.Popen(
            ["ip", "netns", "exec", self.names[dst], sys.executable, "-c", _RECV_CODE,
             str(port), str(timeout)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        try:
            time.sleep(0.3)  # let the receiver bind before sending
            self.runner(src).run(
                [sys.executable, "-c", _SEND_CODE, self.ip4(dst), str(port)],
                root=False, timeout=timeout + 2,
            )
            out, _ = receiver.communicate(timeout=timeout + 5)
        finally:
            if receiver.poll() is None:
                receiver.kill()
                receiver.communicate()
        return out.strip() == "got"

    # -- sockets created inside the attacker namespace ---------------------

    def raw_socket(self, interface: str = BRIDGE) -> socket.socket:
        """AF_PACKET socket bound to ``interface`` inside the attacker namespace.

        Matches ``factory(interface)`` (ARPSpoofer) and ``factory()`` (PacketBus,
        which binds itself).
        """
        fd_ns = os.open(f"/var/run/netns/{self.names['attacker']}", os.O_RDONLY)
        fd_orig = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        try:
            os.setns(fd_ns, os.CLONE_NEWNET)
            try:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
                sock.bind((interface, 0))
            finally:
                os.setns(fd_orig, os.CLONE_NEWNET)
        finally:
            os.close(fd_ns)
            os.close(fd_orig)
        return sock

import ipaddress
import re
import netifaces
from scapy.all import ARP, Ether, srp1  # pylint: disable=no-name-in-module

import evillimiter.console.shell as shell
from evillimiter.common.globals import IP_FORWARD_LOC
from evillimiter.networking.rule_generator import RuleGenerator


def get_default_interface():
    """
    Returns the default IPv4 interface
    """
    gateways = netifaces.gateways()
    if "default" in gateways and netifaces.AF_INET in gateways["default"]:
        return gateways["default"][netifaces.AF_INET][1]


def get_default_gateway():
    """
    Returns the default IPv4 gateway address
    """
    gateways = netifaces.gateways()
    if "default" in gateways and netifaces.AF_INET in gateways["default"]:
        return gateways["default"][netifaces.AF_INET][0]


def _usable_link_local(text):
    """Return the bare fe80::/10 address string, or None (scope suffix stripped)."""
    try:
        address = ipaddress.IPv6Address(str(text).split("%", 1)[0])
    except ValueError:
        return None
    return str(address) if address.is_link_local else None


def get_interface_link_local_ipv6(interface):
    """
    Returns the first IPv6 link-local (fe80::/10) address of an interface, or None
    """
    try:
        addresses = netifaces.ifaddresses(interface).get(netifaces.AF_INET6, [])
    except ValueError:
        return None
    for entry in addresses:
        found = _usable_link_local(entry.get("addr", ""))
        if found is not None:
            return found
    return None


def resolve_gateway_link_local_ipv6(interface, runner):
    """
    Returns the default route's IPv6 link-local next hop on an interface, or None.
    Runs `ip -6 route show default dev IFACE` as argv (no shell).
    """
    result = runner.run(
        ["ip", "-6", "route", "show", "default", "dev", interface],
        root=False,
        timeout=5.0,
    )
    if not result.ok:
        return None
    for line in result.stdout.splitlines():
        tokens = line.split()
        if "via" not in tokens:
            continue
        index = tokens.index("via")
        if index + 1 >= len(tokens):
            continue
        found = _usable_link_local(tokens[index + 1])
        if found is not None:
            return found
    return None


def get_default_netmask(interface):
    """
    Returns the default IPv4 netmask associated to an interface
    """
    ifaddrs = netifaces.ifaddresses(interface)
    if netifaces.AF_INET in ifaddrs:
        return ifaddrs[netifaces.AF_INET][0].get("netmask")


def get_local_ip(interface):
    """
    Returns the IPv4 address of the local interface (attacker's IP)
    """
    ifaddrs = netifaces.ifaddresses(interface)
    if netifaces.AF_INET in ifaddrs:
        return ifaddrs[netifaces.AF_INET][0].get("addr")


def get_mac_by_ip(interface, address):
    """
    Resolves hardware address from IP by sending ARP request
    and receiving ARP response
    """
    # Layer-2 ARP request (Scapy 2.8+ rejects iface= on L3 sr1() for ARP packets)
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=address)
    response = srp1(packet, timeout=3, verbose=0, iface=interface)

    if response is not None and ARP in response:
        return response[ARP].hwsrc


def exists_interface(interface):
    """
    Determines whether or not a given interface exists
    """
    return interface in netifaces.interfaces()


def flush_network_settings(interface, runner=None, state_store=None):
    """Surgical cleanup of tool-owned network state via NetworkJanitor.

    Delegates to :class:`~evillimiter.networking.janitor.NetworkJanitor.flush`.
    Returns a :class:`~evillimiter.networking.janitor.FlushReport`.
    """
    from evillimiter.networking.command_runner import CommandRunner
    from evillimiter.networking.janitor import NetworkJanitor

    runner = runner or CommandRunner()
    janitor = NetworkJanitor(interface, runner, state_store=state_store)
    return janitor.flush()


def validate_ip_address(ip):
    return re.match(r"^(\d{1,3}\.){3}(\d{1,3})$", ip) is not None


def validate_mac_address(mac):
    return re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mac) is not None


def create_qdisc_root(interface, runner=None):
    """Create the tool-owned tc root qdisc via TcController.

    Delegates to :class:`~evillimiter.networking.traffic_control.TcController`
    which owns root handle ``10:`` and the reserved default class ``10:30``.
    Returns True on success, False otherwise.
    """
    from evillimiter.networking.command_runner import CommandRunner
    from evillimiter.networking.traffic_control import TcController

    runner = runner or CommandRunner()
    tc = TcController(interface, runner)
    try:
        tc.ensure_root()
        return True
    except Exception:
        return False


def delete_qdisc_root(interface, runner=None):
    """Delete the tool-owned tc root qdisc via TcController.

    Delegates to :class:`~evillimiter.networking.traffic_control.TcController`
    (only when probed as OWNED; returns False for FOREIGN/LEGACY/ABSENT).
    """
    from evillimiter.networking.command_runner import CommandRunner
    from evillimiter.networking.traffic_control import TcController, RootState

    runner = runner or CommandRunner()
    tc = TcController(interface, runner)
    try:
        if tc.probe_root() is RootState.OWNED:
            tc.cleanup_owned()
            return 0
        return 1
    except Exception:
        return 1


def enable_ip_forwarding():
    return (
        shell.execute_suppressed(["sysctl", "-w", "{}=1".format(IP_FORWARD_LOC)]) == 0
    )


def disable_ip_forwarding():
    return (
        shell.execute_suppressed(["sysctl", "-w", "{}=0".format(IP_FORWARD_LOC)]) == 0
    )


class ValueConverter:
    @staticmethod
    def byte_to_bit(v):
        return v * 8


class BitRate(object):
    def __init__(self, rate=0):
        self.rate = rate

    def __eq__(self, other):
        if not isinstance(other, BitRate):
            return NotImplemented
        return self.rate == other.rate

    def __hash__(self):
        return hash(self.rate)

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        counter = 0
        r = self.rate

        while True:
            if r >= 1000:
                r /= 1000
                counter += 1
            else:
                unit = ""
                if counter == 0:
                    unit = "bit"
                elif counter == 1:
                    unit = "kbit"
                elif counter == 2:
                    unit = "mbit"
                elif counter == 3:
                    unit = "gbit"

                return "{}{}".format(int(r), unit)

            if counter > 3:
                raise Exception("Bitrate limit exceeded")

    def __mul__(self, other):
        if isinstance(other, BitRate):
            return BitRate(int(self.rate * other.rate))
        return BitRate(int(self.rate * other))

    def fmt(self, fmt):
        string = self.__str__()
        end = len([_ for _ in string if _.isdigit()])
        num = int(string[:end])

        return "{}{}".format(fmt % num, string[end:])

    @classmethod
    def from_rate_string(cls, rate_string):
        return cls(BitRate._bit_value(rate_string))

    @staticmethod
    def _bit_value(rate_string):
        number = 0  # rate number
        offset = 0  # string offset

        for c in rate_string:
            if c.isdigit():
                number = number * 10 + int(c)
                offset += 1
            else:
                break

        unit = rate_string[offset:].lower()

        if unit == "bit":
            return number
        elif unit == "kbit":
            return number * 1000
        elif unit == "mbit":
            return number * 1000**2
        elif unit == "gbit":
            return number * 1000**3
        else:
            raise Exception("Invalid bitrate")


class ByteValue(object):
    def __init__(self, value=0):
        self.value = value

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        counter = 0
        v = self.value

        while True:
            if v >= 1024:
                v /= 1024
                counter += 1
            else:
                unit = ""
                if counter == 0:
                    unit = "b"
                elif counter == 1:
                    unit = "kb"
                elif counter == 2:
                    unit = "mb"
                elif counter == 3:
                    unit = "gb"
                elif counter == 4:
                    unit = "tb"

                return "{}{}".format(int(v), unit)

            if counter > 3:
                raise Exception("Byte value limit exceeded")

    def __int__(self):
        return self.value

    def __add__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value + other.value))
        return ByteValue(int(self.value + other))

    def __sub__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value - other.value))
        return ByteValue(int(self.value - other))

    def __mul__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value * other.value))
        return ByteValue(int(self.value * other))

    def __ge__(self, other):
        if isinstance(other, ByteValue):
            return self.value >= other.value
        return self.value >= other

    def fmt(self, fmt):
        string = self.__str__()
        end = len([_ for _ in string if _.isdigit()])
        num = int(string[:end])

        return "{}{}".format(fmt % num, string[end:])

    @classmethod
    def from_byte_string(cls, byte_string):
        return cls(ByteValue._byte_value(byte_string))

    @staticmethod
    def _byte_value(byte_string):
        number = 0  # rate number
        offset = 0  # string offset

        for c in byte_string:
            if c.isdigit():
                number = number * 10 + int(c)
                offset += 1
            else:
                break

        unit = byte_string[offset:].lower()

        if unit == "b":
            return number
        elif unit == "kb":
            return number * 1024
        elif unit == "mb":
            return number * 1024**2
        elif unit == "gb":
            return number * 1024**3
        elif unit == "tb":
            return number * 1024**4
        else:
            raise Exception("Invalid byte string")

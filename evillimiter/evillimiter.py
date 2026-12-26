"""evillimiter main entry point.

Parses CLI arguments, resolves network topology, runs preflight checks,
performs startup recovery (--flush via NetworkJanitor hook when available),
and launches the interactive menu bound to a NetworkRuntime.
"""
import re
import os
import os.path
import argparse
import platform
import collections
from importlib.metadata import version as get_package_version  # noqa: F401

# ============================================================================
# Suppress Scapy and Python warnings BEFORE importing local modules
# This must be done early to prevent Scapy startup warnings from cluttering
# the terminal (IPv6 routes, runtime warnings, deprecation warnings, etc.)
# ============================================================================
import logging
import warnings

# Suppress Scapy runtime warnings (IPv6, route warnings, etc.)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy").setLevel(logging.ERROR)

# Suppress Python deprecation and other warnings
warnings.filterwarnings("ignore", category=Warning)
warnings.filterwarnings("ignore", category=DeprecationWarning)
warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=ResourceWarning)

# Suppress Scapy's own verbose output (if conf is available early)
try:
    from scapy.config import conf

    conf.verb = 0  # Disable Scapy verbose mode globally
except ImportError:
    pass  # Scapy not yet loaded, will be configured later
# ============================================================================

import evillimiter.networking.utils as netutils
from evillimiter.menus.main_menu import MainMenu
from evillimiter.console.banner import get_main_banner
from evillimiter.console.io import IO
from evillimiter.networking.cleanup import initialize_cleanup

InitialArguments = collections.namedtuple(
    "InitialArguments", "interface, gateway_ip, netmask, gateway_mac, attacker_ip"
)


def get_init_content():
    with open(
        os.path.join(os.path.abspath(os.path.dirname(__file__)), "__init__.py"), "r"
    ) as f:
        return f.read()


def get_version():
    version_match = re.search(
        r'^__version__ = [\'"](\d\.\d\.\d)[\'"]', get_init_content(), re.M
    )
    if version_match:
        return version_match.group(1)

    raise RuntimeError("Unable to locate version string.")


def get_description():
    desc_match = re.search(
        r'^__description__\s*=\s*(?:\(\s*)?[\'"](.*?)[\'"]',
        get_init_content(),
        re.M | re.S,
    )
    if desc_match:
        return desc_match.group(1)

    raise RuntimeError("Unable to locate description string.")


def is_privileged():
    return os.geteuid() == 0


def is_linux():
    return platform.system() == "Linux"


def parse_arguments():
    """
    Parses the main command-line arguments (sys.argv)
    using argparse
    """
    parser = argparse.ArgumentParser(description=get_description())
    parser.add_argument(
        "-i",
        "--interface",
        help="network interface connected to the target network. automatically resolved if not specified.",
    )
    parser.add_argument(
        "-g",
        "--gateway-ip",
        dest="gateway_ip",
        help="default gateway ip address. automatically resolved if not specified.",
    )
    parser.add_argument(
        "-m",
        "--gateway-mac",
        dest="gateway_mac",
        help="gateway mac address. automatically resolved if not specified.",
    )
    parser.add_argument(
        "-n",
        "--netmask",
        help="netmask for the network. automatically resolved if not specified.",
    )
    parser.add_argument(
        "-f",
        "--flush",
        action="store_true",
        help="flush tool-owned iptables/tc state and exit.",
    )
    parser.add_argument(
        "--colorless", action="store_true", help="disable colored output."
    )

    return parser.parse_args()


def _run_janitor_flush(interface: str) -> bool:
    """Explicit cleanup of tool-owned state via NetworkJanitor.flush.

    Preflight-lite first: missing binaries are reported instead of crashing.
    Returns True only when the flush actually ran (no refusal); the caller
    exits non-zero otherwise, so a refused flush never prints success.
    """
    import shutil
    missing = [t for t in ("tc", "iptables", "ipset") if shutil.which(t) is None]
    if missing:
        IO.error("missing required tools: {}".format(", ".join(missing)))
        return False
    try:
        from evillimiter.networking.janitor import NetworkJanitor
    except ImportError:
        IO.error("janitor module unavailable; cannot flush.")
        return False
    from evillimiter.networking.command_runner import CommandRunner
    from evillimiter.networking.firewall import make_firewall_backend
    from evillimiter.networking.traffic_control import TcController
    runner = CommandRunner()
    janitor = NetworkJanitor(
        interface, runner,
        firewall=make_firewall_backend(runner),
        tc=TcController(interface, runner),
    )
    report = janitor.flush()
    for msg in getattr(report, "warnings", []):
        IO.warning(msg)
    # A refusal (live foreign pid or different-interface marker) is the only
    # warning that means the flush did not happen.
    refused = any("refusing to flush" in w for w in report.warnings)
    return not refused


def _register_runtime_shutdown(cleanup_mgr, runtime) -> None:
    """Exit path (atexit/SIGINT/finally) restores our own forwarding + marker."""
    if cleanup_mgr is not None and runtime is not None:
        cleanup_mgr.register_shutdown(runtime.shutdown)


def _startup_recovery(runtime) -> bool:
    """Claim state via runtime.prepare (janitor.recover inside). Never raises."""
    try:
        runtime.prepare()
        return True
    except Exception as exc:
        IO.error("startup recovery failed: {}".format(exc))
        return False


def process_arguments(args):
    """
    Processes the specified command-line arguments, adds them to a named tuple
    and returns.
    Executes actions specified in the command line, e.g. flush network settings
    """
    if args.interface is None:
        interface = netutils.get_default_interface()
        if interface is None:
            IO.error("default interface could not be resolved. specify manually (-i).")
            return
    else:
        interface = args.interface
        if not netutils.exists_interface(interface):
            IO.error(
                "interface {}{}{} does not exist.".format(
                    IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL
                )
            )
            return

    IO.ok(
        "interface: {}{}{}".format(
            IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL
        )
    )

    if args.gateway_ip is None:
        gateway_ip = netutils.get_default_gateway()
        if gateway_ip is None:
            IO.error(
                "default gateway address could not be resolved. specify manually (-g)."
            )
            return
    else:
        gateway_ip = args.gateway_ip

    IO.ok(
        "gateway ip: {}{}{}".format(
            IO.Fore.LIGHTYELLOW_EX, gateway_ip, IO.Style.RESET_ALL
        )
    )

    if args.gateway_mac is None:
        gateway_mac = netutils.get_mac_by_ip(interface, gateway_ip)
        if gateway_mac is None:
            IO.error("gateway mac address could not be resolved.")
            return
    else:
        if netutils.validate_mac_address(args.gateway_mac):
            gateway_mac = args.gateway_mac.lower()
        else:
            IO.error("gateway mac is invalid.")
            return

    IO.ok(
        "gateway mac: {}{}{}".format(
            IO.Fore.LIGHTYELLOW_EX, gateway_mac, IO.Style.RESET_ALL
        )
    )

    if args.netmask is None:
        netmask = netutils.get_default_netmask(interface)
        if netmask is None:
            IO.error("netmask could not be resolved. specify manually (-n).")
            return
    else:
        netmask = args.netmask

    IO.ok("netmask: {}{}{}".format(IO.Fore.LIGHTYELLOW_EX, netmask, IO.Style.RESET_ALL))

    # Get attacker's own IP address
    attacker_ip = netutils.get_local_ip(interface)
    if attacker_ip is None:
        IO.error("attacker ip address could not be resolved.")
        return

    IO.ok(
        "attacker ip: {}{}{}".format(
            IO.Fore.LIGHTYELLOW_EX, attacker_ip, IO.Style.RESET_ALL
        )
    )

    if args.flush:
        ok = _run_janitor_flush(interface)
        IO.spacer()
        if ok:
            IO.ok("flushed network settings")
        else:
            IO.error("flush was refused or failed; see warnings above")
            raise SystemExit(1)
        return

    return InitialArguments(
        interface=interface,
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac,
        netmask=netmask,
        attacker_ip=attacker_ip,
    )


def apply_arguments(args):
    """
    Runs preflight checks and startup recovery for the resolved topology.
    Returns the InitialArguments tuple on success, or None on failure.
    """
    if not isinstance(args, InitialArguments):
        # args came from parse_arguments; resolve topology first
        args = process_arguments(args)
        if args is None:
            return None

    from evillimiter.networking.runtime import NetworkRuntime

    try:
        runtime = NetworkRuntime.create(
            args.interface,
            args.gateway_ip,
            args.gateway_mac,
            args.attacker_ip,
        )
    except Exception as exc:
        IO.error("failed to build network runtime: {}".format(exc))
        return None

    # Run preflight before startup recovery
    report = runtime.preflight()
    if not report.ok:
        for msg in report.messages:
            IO.error(msg)
        return None

    # Startup recovery: claim marker before any kernel mutation; never crash.
    if not _startup_recovery(runtime):
        return None

    # Stash the runtime on the args tuple so run() can wire it into MainMenu
    args = args._replace(runtime=runtime) if hasattr(args, "_replace") else args
    # InitialArguments is a namedtuple; rebuild with runtime
    extended = collections.namedtuple(
        "InitialArguments",
        InitialArguments._fields + ("runtime", "flush"),
    )(*args, runtime, False)
    return extended


def initialize(interface):
    """
    Sets up requirements, e.g. IP-Forwarding.
    Preflight is handled by apply_arguments; the tc root is owned by the
    runtime's TcController (created on demand), not created here.
    """
    if not netutils.enable_ip_forwarding():
        IO.spacer()
        IO.error("ip forwarding could not be enabled.")
        return False

    return True


def run():
    """
    Main entry point of the application
    """
    version = get_version()
    args = parse_arguments()

    IO.initialize(args.colorless)
    IO.print(get_main_banner(version))

    if not is_linux():
        IO.error("run under linux.")
        return

    if not is_privileged():
        IO.error("run as root.")
        return

    # Resolve topology and run preflight + recovery
    resolved = apply_arguments(args)
    if resolved is None:
        return

    # --flush exits before the menu; only reach here when flush was not requested.
    # Build the menu, injecting the runtime from apply_arguments when available
    runtime = getattr(resolved, "runtime", None)

    # ========== Initialize Bulletproof Cleanup Manager FIRST ==========
    # This ensures network safety even if the application crashes
    cleanup_mgr = None
    try:
        IO.spacer()
        cleanup_mgr = initialize_cleanup(resolved.interface, verbose=True)
        _register_runtime_shutdown(cleanup_mgr, runtime)
        IO.spacer()

        if initialize(resolved.interface):
            IO.spacer()
            menu = MainMenu(
                version,
                resolved.interface,
                resolved.gateway_ip,
                resolved.gateway_mac,
                resolved.netmask,
                cleanup_mgr,
                resolved.attacker_ip,
                runtime=runtime,
            )
            menu.start()
    finally:
        # Cleanup manager handles signals/atexit, but this ensures clean exit
        # even when the menu loop exits via an exception or early return.
        if cleanup_mgr is not None:
            cleanup_mgr.perform_cleanup()


if __name__ == "__main__":
    run()

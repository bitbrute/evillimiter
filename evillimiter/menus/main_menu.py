import time
import socket
import curses
import netaddr
import threading
import collections
from terminaltables import SingleTable

import evillimiter.networking.utils as netutils
from .menu import CommandMenu
from evillimiter.networking.utils import BitRate
from evillimiter.console.io import IO
from evillimiter.console.chart import BarChart
from evillimiter.console.banner import get_main_banner
from evillimiter.networking.host import Host
from evillimiter.networking.limit import Limiter, Direction
from evillimiter.networking.spoof import ARPSpoofer
from evillimiter.networking.scan import HostScanner
from evillimiter.networking.monitor import BandwidthMonitor
from evillimiter.networking.watch import HostWatcher
from evillimiter.networking.tracker import MACAddressTracker, MACTrackingCallback
from evillimiter.networking.cleanup import get_conntrack_manager


class MainMenu(CommandMenu):
    def __init__(
        self,
        version,
        interface,
        gateway_ip,
        gateway_mac,
        netmask,
        cleanup_mgr=None,
        attacker_ip=None,
    ):
        super().__init__()
        self.prompt = "({}Main{}) >>> ".format(IO.Style.BRIGHT, IO.Style.RESET_ALL)
        self.parser.add_subparser("clear", self._clear_handler)

        hosts_parser = self.parser.add_subparser("hosts", self._hosts_handler)
        hosts_parser.add_flag("--force", "force")

        scan_parser = self.parser.add_subparser("scan", self._scan_handler)
        scan_parser.add_parameterized_flag("--range", "iprange")
        scan_parser.add_flag("--stealth", "stealth")
        scan_parser.add_flag("--no-fingerprint", "no_fingerprint")

        limit_parser = self.parser.add_subparser("limit", self._limit_handler)
        limit_parser.add_parameter("id")
        limit_parser.add_parameter("rate")
        limit_parser.add_flag("--upload", "upload")
        limit_parser.add_flag("--download", "download")

        block_parser = self.parser.add_subparser("block", self._block_handler)
        block_parser.add_parameter("id")
        block_parser.add_flag("--upload", "upload")
        block_parser.add_flag("--download", "download")

        free_parser = self.parser.add_subparser("free", self._free_handler)
        free_parser.add_parameter("id")

        add_parser = self.parser.add_subparser("add", self._add_handler)
        add_parser.add_parameter("ip")
        add_parser.add_parameterized_flag("--mac", "mac")

        monitor_parser = self.parser.add_subparser("monitor", self._monitor_handler)
        monitor_parser.add_parameterized_flag("--interval", "interval")

        analyze_parser = self.parser.add_subparser("analyze", self._analyze_handler)
        analyze_parser.add_parameter("id")
        analyze_parser.add_parameterized_flag("--duration", "duration")

        watch_parser = self.parser.add_subparser("watch", self._watch_handler)
        watch_add_parser = watch_parser.add_subparser("add", self._watch_add_handler)
        watch_add_parser.add_parameter("id")
        watch_remove_parser = watch_parser.add_subparser(
            "remove", self._watch_remove_handler
        )
        watch_remove_parser.add_parameter("id")
        watch_set_parser = watch_parser.add_subparser("set", self._watch_set_handler)
        watch_set_parser.add_parameter("attribute")
        watch_set_parser.add_parameter("value")

        monopoly_parser = self.parser.add_subparser("monopoly", self._monopoly_handler)
        monopoly_parser.add_parameter("state")
        monopoly_parser.add_parameterized_flag("--exclude", "exclude")

        self.parser.add_subparser("help", self._help_handler)
        self.parser.add_subparser("?", self._help_handler)

        self.parser.add_subparser("quit", self._quit_handler)
        self.parser.add_subparser("exit", self._quit_handler)

        self.version = version  # application version
        self.interface = interface  # specified IPv4 interface
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac
        self.netmask = netmask
        self.attacker_ip = attacker_ip  # attacker's own IP address
        self.cleanup_mgr = cleanup_mgr  # Cleanup manager for graceful shutdown

        # range of IP address calculated from gateway IP and netmask
        self.iprange = list(
            netaddr.IPNetwork("{}/{}".format(self.gateway_ip, self.netmask))
        )

        self.host_scanner = HostScanner(
            self.interface, self.iprange, self.gateway_ip, self.attacker_ip
        )
        # Initialize bandwidth monitor first
        self.bandwidth_monitor = BandwidthMonitor(self.interface, 1)
        # Pass monitor to spoofer for adaptive attack intensity
        self.arp_spoofer = ARPSpoofer(
            self.interface, self.gateway_ip, self.gateway_mac, self.bandwidth_monitor
        )
        self.limiter = Limiter(self.interface, self.gateway_ip, self.gateway_mac)
        self.host_watcher = HostWatcher(
            self.host_scanner, self._reconnect_callback, self.bandwidth_monitor
        )

        # MAC Address Tracker for anti-evasion (handles IP address changes)
        self.mac_tracker = MACAddressTracker(self.interface, self.gateway_ip)
        self._mac_tracking_callback = MACTrackingCallback(
            self.arp_spoofer,
            self.limiter,
            self.bandwidth_monitor,
            self.host_watcher,
            lambda host: None,  # No-op: kernel-only blocking
            lambda host: None,  # No-op: kernel-only blocking
        )

        # holds discovered hosts
        self.hosts = []
        self.hosts_lock = threading.Lock()

        # Network crash monitoring
        self._network_crash_monitor_running = False
        self._surgical_cleanup_lock = threading.Lock()
        self._surgical_cleanup_done = False
        self._start_network_crash_monitor()

        # ========== Register cleanup callbacks with manager ==========
        if self.cleanup_mgr:
            self.cleanup_mgr.register_stop_callback(self.arp_spoofer.stop)
            self.cleanup_mgr.register_stop_callback(self.bandwidth_monitor.stop)
            self.cleanup_mgr.register_stop_callback(self.host_watcher.stop)
            self.cleanup_mgr.register_stop_callback(self.mac_tracker.stop)
            self.cleanup_mgr.register_stop_callback(self._surgical_network_cleanup)
            self.cleanup_mgr.register_stop_callback(self.limiter.cleanup)
            self.cleanup_mgr.register_stop_callback(
                get_conntrack_manager().disable_all_notrack
            )
            IO.ok("[MainMenu] Cleanup callbacks registered with safety watchdog")
        # ==============================================================

        # Register emergency cleanup callback with ARPSpoofer
        self.arp_spoofer.set_cleanup_callback(self._emergency_network_cleanup)

        self._print_help_reminder()

        # start the spoof thread
        self.arp_spoofer.start()
        # start the bandwidth monitor thread
        self.bandwidth_monitor.start()
        # start the host watch thread
        self.host_watcher.start()

    def _start_network_crash_monitor(self):
        """
        Start background thread to monitor for network crashes.
        Checks if ARPSpoofer has crashed and triggers cleanup if needed.
        """

        def monitor_worker():
            self._network_crash_monitor_running = True
            while self._network_crash_monitor_running:
                try:
                    # Check if network crashed
                    if self.arp_spoofer.network_crashed:
                        IO.error(
                            "[WATCHDOG] Network crash detected - triggering emergency cleanup"
                        )
                        self._emergency_network_cleanup()
                        break  # Stop monitoring after crash
                    time.sleep(2)  # Check every 2 seconds
                except Exception:
                    pass

        monitor_thread = threading.Thread(
            target=monitor_worker, daemon=True, name="NetworkCrashMonitor"
        )
        monitor_thread.start()

    def _emergency_network_cleanup(self):
        """
        Emergency cleanup procedure called when network crashes.
        Attempts to clean up iptables rules and free all hosts.
        """
        try:
            IO.error("[EMERGENCY] Performing emergency cleanup...")
            self._surgical_network_cleanup()
            IO.ok(
                "[EMERGENCY] Cleanup complete. You may need to manually restart the network interface."
            )
            IO.ok(
                '[EMERGENCY] Tip: Try "sudo ip link set {0} down && sudo ip link set {0} up"'.format(
                    self.interface
                )
            )
        except Exception as e:
            IO.error(f"[EMERGENCY] Cleanup error: {str(e)}")

    def _surgical_network_cleanup(self):
        """
        Remove only tool-owned host rules and stopping services.

        This is safe to call multiple times. It frees host-specific rules,
        removes tracked MAC/IP watchers, and clears the tool-owned limiter
        state without touching Docker/KVM chains.
        """
        with self._surgical_cleanup_lock:
            if self._surgical_cleanup_done:
                return
            self._surgical_cleanup_done = True

        self._network_crash_monitor_running = False

        for stopper in (
            self.mac_tracker.stop,
            self.host_watcher.stop,
            self.bandwidth_monitor.stop,
            self.arp_spoofer.stop,
        ):
            try:
                stopper()
            except Exception:
                pass

        with self.hosts_lock:
            hosts_snapshot = self.hosts.copy()

        freed_count = 0
        for host in hosts_snapshot:
            try:
                if host.blocked or host.limited or host.spoofed or host.watched:
                    self._free_host(host)
                    freed_count += 1
            except Exception:
                pass

        try:
            self.limiter.cleanup()
        except Exception:
            pass

        try:
            get_conntrack_manager().disable_all_notrack()
        except Exception:
            pass

        if freed_count > 0:
            IO.ok(f"[Cleanup] Freed {freed_count} host(s) with surgical teardown")

    def interrupt_handler(self, ctrl_c=True):
        if ctrl_c:
            IO.spacer()

        IO.ok("cleaning up... stand by...")

        self._surgical_network_cleanup()

    def _scan_handler(self, args):
        """
        Handles 'scan' command-line argument
        (Re)scans for hosts on the network

        Usage:
            scan                           - Fast broadcast scan (noisy, detectable)
            scan --stealth                 - Polite scan (slow, stealthy, IDS-safe)
            scan --no-fingerprint          - Fast scan without active probes
            scan --stealth --no-fingerprint - Maximum stealth (passive only)
            scan --range 10.0.0.0/24 --stealth
        """
        if args.iprange:
            iprange = self._parse_iprange(args.iprange)
            if iprange is None:
                IO.error("invalid ip range.")
                return
        else:
            iprange = None

        # Check for stealth mode
        stealth_mode = hasattr(args, "stealth") and args.stealth
        no_fingerprint = hasattr(args, "no_fingerprint") and args.no_fingerprint

        if stealth_mode:
            IO.ok("[Stealth Mode] Polite scan enabled (randomized + jittered)")
            IO.ok("  ⚠ This will be slower but avoids IDS detection")
            IO.ok("  ⚠ DNS queries disabled (passive resolution only)")

        if no_fingerprint:
            IO.ok("[OpSec] Active fingerprinting disabled (--no-fingerprint)")
            IO.ok("  ⚠ UPnP/mDNS/NetBIOS probes skipped (passive MAC OUI only)")

        with self.hosts_lock:
            for host in self.hosts:
                self._free_host(host)

        IO.spacer()
        hosts = self.host_scanner.scan(
            iprange, stealth=stealth_mode, no_fingerprint=no_fingerprint
        )

        # Filter out gateway IP to prevent accidental blocking
        hosts = [host for host in hosts if host.ip != self.gateway_ip]

        self.hosts_lock.acquire()
        self.hosts = hosts
        self.hosts_lock.release()

        IO.ok(
            "{}{}{} hosts discovered.".format(
                IO.Fore.LIGHTYELLOW_EX, len(hosts), IO.Style.RESET_ALL
            )
        )
        IO.spacer()

    def _hosts_handler(self, args):
        """
        Handles 'hosts' command-line argument
        Displays discovered hosts
        """
        table_data = [
            [
                "{}ID{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                "{}IP address{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                "{}MAC address{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                "{}Hostname{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                "{}Status{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            ]
        ]

        with self.hosts_lock:
            for host in self.hosts:
                table_data.append(
                    [
                        "{}{}{}".format(
                            IO.Fore.LIGHTYELLOW_EX,
                            self._get_host_id(host, lock=False),
                            IO.Style.RESET_ALL,
                        ),
                        host.ip,
                        host.mac,
                        host.name,
                        host.pretty_status(),
                    ]
                )

        table = SingleTable(table_data, "Hosts")

        if not args.force and not table.ok:
            IO.error(
                "table does not fit terminal. resize or decrease font size. you can also force the display (--force)."
            )
            return

        IO.spacer()
        IO.print(table.table)
        IO.spacer()

    def _limit_handler(self, args):
        """
        Handles 'limit' command-line argument
        Limits bandwith of host to specified rate
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        try:
            rate = BitRate.from_rate_string(args.rate)
        except Exception:
            IO.error("limit rate is invalid.")
            return

        direction = self._parse_direction_args(args)

        for host in hosts:
            self.arp_spoofer.add(host)
            self.limiter.limit(host, direction, rate)
            self.bandwidth_monitor.add(host)

            IO.ok(
                "{}{}{r} {} {}limited{r} to {}.".format(
                    IO.Fore.LIGHTYELLOW_EX,
                    host.ip,
                    Direction.pretty_direction(direction),
                    IO.Fore.LIGHTRED_EX,
                    rate,
                    r=IO.Style.RESET_ALL,
                )
            )

    def _block_handler(self, args):
        """
        Handles 'block' command-line argument
        Blocks internet communication for host with Active Kill capability
        Features:
        - ARP Spoofing + Aggressive Burst Mode (3 packets, 0.3-0.6s interval)
        - Active Packet Injection: TCP RST for connections, ICMP for UDP
        - Automatic watch (reconnection monitoring) for blocked hosts
        - MAC Address Tracking (anti-evasion: auto-updates if device changes IP)
        """
        hosts = self._get_hosts_by_ids(args.id)
        direction = self._parse_direction_args(args)

        if hosts is not None and len(hosts) > 0:
            for host in hosts:
                if not host.spoofed:
                    self.arp_spoofer.add(host)

                self.limiter.block(host, direction)
                self.bandwidth_monitor.add(host)

                # Auto-watch: Automatically initiate monitoring for blocked hosts
                # This eliminates the need for users to manually execute 'watch add' command
                self.host_watcher.add(host)

                # MAC Address Tracker: Start monitoring for IP address changes (anti-evasion)
                # If the device changes its IP (DHCP renewal, static reassignment),
                # the tracker will automatically update the block to target the new IP
                self._start_mac_tracking(host)

                IO.ok(
                    "{}{}{r} {} {}blocked{r} (Kernel Drop Filter - Zero Overhead).".format(
                        IO.Fore.LIGHTYELLOW_EX,
                        host.ip,
                        Direction.pretty_direction(direction),
                        IO.Fore.RED,
                        r=IO.Style.RESET_ALL,
                    )
                )

    def _free_handler(self, args):
        """
        Handles 'free' command-line argument
        Frees the host from all limitations
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is not None and len(hosts) > 0:
            for host in hosts:
                self._free_host(host)

    def _add_handler(self, args):
        """
        Handles 'add' command-line argument
        Adds custom host to host list
        """
        ip = args.ip
        if not netutils.validate_ip_address(ip):
            IO.error("invalid ip address.")
            return

        if args.mac:
            mac = args.mac
            if not netutils.validate_mac_address(mac):
                IO.error("invalid mac address.")
                return
        else:
            mac = netutils.get_mac_by_ip(self.interface, ip)
            if mac is None:
                IO.error("unable to resolve mac address. specify manually (--mac).")
                return

        name = None
        try:
            host_info = socket.gethostbyaddr(ip)
            name = None if host_info is None else host_info[0]
        except socket.herror:
            pass

        host = Host(ip, mac, name)

        with self.hosts_lock:
            if host in self.hosts:
                IO.error("host does already exist.")
                return

            self.hosts.append(host)

        IO.ok("host added.")

    def _monitor_handler(self, args):
        """
        Handles 'monitor' command-line argument
        Monitors hosts bandwidth usage with scrollable view
        """

        def get_bandwidth_results():
            with self.hosts_lock:
                return [
                    x
                    for x in [(y, self.bandwidth_monitor.get(y)) for y in self.hosts]
                    if x[1] is not None
                ]

        def display(stdscr, interval):
            # Initialize colors if supported
            if curses.has_colors():
                curses.init_pair(1, curses.COLOR_YELLOW, curses.COLOR_BLACK)
                curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)
                curses.init_pair(3, curses.COLOR_CYAN, curses.COLOR_BLACK)

            # Configure screen
            curses.curs_set(0)  # Hide cursor
            stdscr.nodelay(1)  # Non-blocking input
            stdscr.timeout(100)  # 100ms timeout for getch()

            scroll_pos = 0  # Current scroll position

            while True:
                host_results = get_bandwidth_results()
                if not host_results:
                    break

                max_y, max_x = stdscr.getmaxyx()
                # Handle None hostnames by using empty string
                hname_max_len = max([len(x[0].name or "") for x in host_results])

                header_off = [
                    ("ID", 5),
                    ("IP address", 18),
                    ("Hostname", hname_max_len + 2),
                    ("Current (per s)", 20),
                    ("Total", 16),
                    ("Packets", 0),
                ]

                # Calculate required width
                required_width = sum([h[1] for h in header_off]) + 4

                # Create a pad large enough for all content
                # Height = header + hosts + footer + margins
                pad_height = len(host_results) + 10
                pad_width = max(required_width, max_x)

                try:
                    pad = curses.newpad(pad_height, pad_width)
                except curses.error:
                    # Fallback: use very large dimensions
                    pad = curses.newpad(1000, 500)

                # Title
                title = "=== Bandwidth Monitor (↑/↓ or j/k to scroll, q to quit) ==="
                try:
                    if curses.has_colors():
                        pad.addstr(0, 2, title, curses.color_pair(2) | curses.A_BOLD)
                    else:
                        pad.addstr(0, 2, title, curses.A_BOLD)
                except curses.error:
                    pass

                # Headers
                y_off = 2
                x_off = 2
                for header in header_off:
                    try:
                        if curses.has_colors():
                            pad.addstr(
                                y_off,
                                x_off,
                                header[0],
                                curses.color_pair(1) | curses.A_BOLD,
                            )
                        else:
                            pad.addstr(y_off, x_off, header[0], curses.A_BOLD)
                        x_off += header[1]
                    except curses.error:
                        pass

                # Separator
                y_off += 1
                try:
                    pad.addstr(y_off, 2, "-" * (required_width - 4))
                except curses.error:
                    pass

                # Host data
                y_off += 1
                for host, result in host_results:
                    result_data = [
                        str(self._get_host_id(host)),
                        host.ip,
                        host.name or "",  # Handle None hostnames
                        "{}↑ {}↓".format(result.upload_rate, result.download_rate),
                        "{}↑ {}↓".format(
                            result.upload_total_size, result.download_total_size
                        ),
                        "{}↑ {}↓".format(
                            result.upload_total_count, result.download_total_count
                        ),
                    ]

                    x_off = 2
                    for j, string in enumerate(result_data):
                        try:
                            if curses.has_colors() and j == 0:  # Highlight ID
                                pad.addstr(y_off, x_off, string, curses.color_pair(3))
                            else:
                                pad.addstr(y_off, x_off, string)
                            x_off += header_off[j][1]
                        except curses.error:
                            pass

                    y_off += 1

                # Footer with instructions
                y_off += 1
                footer_lines = [
                    "Controls: ↑/↓ or j/k = scroll | q = quit | Interval: {}ms".format(
                        int(interval * 1000)
                    ),
                    "Monitoring {} host(s)".format(len(host_results)),
                ]
                for line in footer_lines:
                    try:
                        if curses.has_colors():
                            pad.addstr(y_off, 2, line, curses.color_pair(2))
                        else:
                            pad.addstr(y_off, 2, line)
                        y_off += 1
                    except curses.error:
                        pass

                # Calculate max scroll position
                content_height = y_off
                max_scroll = max(0, content_height - max_y + 1)
                scroll_pos = max(0, min(scroll_pos, max_scroll))

                # Refresh pad to screen with scroll offset
                try:
                    pad.refresh(scroll_pos, 0, 0, 0, max_y - 1, max_x - 1)
                except curses.error:
                    pass

                # Handle input (non-blocking)
                try:
                    key = stdscr.getch()
                    if key != -1:  # Key was pressed
                        if key in (ord("q"), ord("Q"), 27):  # q or ESC
                            return
                        elif key in (curses.KEY_UP, ord("k"), ord("K")):
                            scroll_pos = max(0, scroll_pos - 1)
                        elif key in (curses.KEY_DOWN, ord("j"), ord("J")):
                            scroll_pos = min(max_scroll, scroll_pos + 1)
                        elif key == curses.KEY_PPAGE:  # Page Up
                            scroll_pos = max(0, scroll_pos - (max_y - 5))
                        elif key == curses.KEY_NPAGE:  # Page Down
                            scroll_pos = min(max_scroll, scroll_pos + (max_y - 5))
                        elif key == curses.KEY_HOME:
                            scroll_pos = 0
                        elif key == curses.KEY_END:
                            scroll_pos = max_scroll
                except curses.error:
                    pass

                # Sleep for interval
                time.sleep(interval)

        interval = 0.5  # in s
        if args.interval:
            if not args.interval.isdigit():
                IO.error("invalid interval.")
                return

            interval = int(args.interval) / 1000  # from ms to s

        if len(get_bandwidth_results()) == 0:
            IO.error("no hosts to be monitored.")
            return

        try:
            curses.wrapper(display, interval)
        except KeyboardInterrupt:
            pass  # User pressed Ctrl+C, exit gracefully
        except curses.error as e:
            IO.error("monitor error occurred: {}".format(str(e)))

    def _analyze_handler(self, args):
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            IO.error("no hosts to be analyzed.")
            return

        duration = 30  # in s
        if args.duration:
            if not args.duration.isdigit():
                IO.error("invalid duration.")
                return

            duration = int(args.duration)

        hosts_to_be_freed = set()
        host_values = {}

        for host in hosts:
            if not host.spoofed:
                hosts_to_be_freed.add(host)

            self.arp_spoofer.add(host)
            self.bandwidth_monitor.add(host)

            host_result = self.bandwidth_monitor.get(host)
            host_values[host] = {}
            host_values[host]["prev"] = (
                host_result.upload_total_size,
                host_result.download_total_size,
            )

        IO.ok("analyzing traffic for {}s.".format(duration))
        time.sleep(duration)

        error_occurred = False
        for host in hosts:
            host_result = self.bandwidth_monitor.get(host)

            if host_result is None:
                # host reconnected during analysis
                IO.error("host reconnected during analysis.")
                error_occurred = True
            else:
                host_values[host]["current"] = (
                    host_result.upload_total_size,
                    host_result.download_total_size,
                )

        IO.ok("cleaning up...")
        for host in hosts_to_be_freed:
            self._free_host(host)

        if error_occurred:
            return

        upload_chart = BarChart(max_bar_length=29)
        download_chart = BarChart(max_bar_length=29)

        for host in hosts:
            upload_value = (
                host_values[host]["current"][0] - host_values[host]["prev"][0]
            )
            download_value = (
                host_values[host]["current"][1] - host_values[host]["prev"][1]
            )

            prefix = "{}{}{} ({}, {})".format(
                IO.Fore.LIGHTYELLOW_EX,
                self._get_host_id(host),
                IO.Style.RESET_ALL,
                host.ip,
                host.name,
            )

            upload_chart.add_value(upload_value.value, prefix, upload_value)
            download_chart.add_value(download_value.value, prefix, download_value)

        upload_table = SingleTable([[upload_chart.get()]], "Upload")
        download_table = SingleTable([[download_chart.get()]], "Download")

        upload_table.inner_heading_row_border = False
        download_table.inner_heading_row_border = False

        IO.spacer()
        IO.print(upload_table.table)
        IO.print(download_table.table)
        IO.spacer()

    def _watch_handler(self, args):
        if len(args) == 0:
            set_table_data = [
                [
                    "{}Attribute{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                    "{}Value{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                ]
            ]

            hist_table_data = [
                [
                    "{}ID{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                    "{}Old IP address{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                    "{}New IP address{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                    "{}Time{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
                ]
            ]

            iprange = self.host_watcher.iprange
            interval = self.host_watcher.interval

            set_table_data.append(
                [
                    "{}range{}".format(IO.Fore.LIGHTYELLOW_EX, IO.Style.RESET_ALL),
                    (
                        "{} addresses".format(len(iprange))
                        if iprange is not None
                        else "default"
                    ),
                ]
            )

            set_table_data.append(
                [
                    "{}interval{}".format(IO.Fore.LIGHTYELLOW_EX, IO.Style.RESET_ALL),
                    "{}s".format(interval),
                ]
            )

            # Sort hosts by IP address (lowest to highest)
            sorted_hosts = sorted(
                self.host_watcher.hosts, key=lambda h: tuple(map(int, h.ip.split(".")))
            )

            watch_lines = []
            for host in sorted_hosts:
                bandwidth = host.watch_bandwidth or "0B"
                activity = host.watch_activity or "Idle"
                domain = host.watch_domain or "-"
                watch_lines.append(f"[{host.ip}] - {bandwidth} - {activity}: {domain}")

            # Sort reconnection history by host ID (lowest to highest)
            self.hosts_lock.acquire()

            def sort_reconnection_key(recon):
                host_id = self._get_host_id(recon["host"], lock=False)
                return host_id if host_id is not None else float("inf")

            sorted_recons = sorted(
                self.host_watcher.log_list,
                key=sort_reconnection_key,
            )
            self.hosts_lock.release()

            for recon in sorted_recons:
                host_id = self._get_host_id(recon["host"])
                hist_table_data.append(
                    [
                        "{}{}{}".format(
                            IO.Fore.LIGHTYELLOW_EX,
                            host_id if host_id is not None else "-",
                            IO.Style.RESET_ALL,
                        ),
                        recon["old_ip"],
                        recon["new_ip"],
                        recon["time"],
                    ]
                )

            set_table = SingleTable(set_table_data, "Settings")
            hist_table = SingleTable(hist_table_data, "Reconnection History")

            IO.spacer()
            if watch_lines:
                IO.print("Watchlist")
                for line in watch_lines:
                    IO.print(line)
                IO.spacer()
            else:
                IO.print("Watchlist\n(no watched hosts)")
                IO.spacer()
            IO.spacer()
            IO.print(set_table.table)
            IO.spacer()
            IO.print(hist_table.table)
            IO.spacer()

    def _watch_add_handler(self, args):
        """
        Handles 'watch add' command-line argument
        Adds host to the reconnection watch list
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        for host in hosts:
            self.host_watcher.add(host)

    def _watch_remove_handler(self, args):
        """
        Handles 'watch remove' command-line argument
        Removes host from the reconnection watch list
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        for host in hosts:
            self.host_watcher.remove(host)

    def _watch_set_handler(self, args):
        """
        Handles 'watch set' command-line argument
        Modifies settings of the reconnection reconnection watcher
        """
        if args.attribute.lower() in ("range", "iprange", "ip_range"):
            iprange = self._parse_iprange(args.value)
            if iprange is not None:
                self.host_watcher.iprange = iprange
            else:
                IO.error("invalid ip range.")
        elif args.attribute.lower() in ("interval"):
            if args.value.isdigit():
                self.host_watcher.interval = int(args.value)
            else:
                IO.error("invalid interval.")
        else:
            IO.error(
                "{}{}{} is an invalid settings attribute.".format(
                    IO.Fore.LIGHTYELLOW_EX, args.attribute, IO.Style.RESET_ALL
                )
            )

    def _reconnect_callback(self, old_host, new_host):
        """
        Callback that is called when a watched host reconnects
        Method will run in a separate thread
        """
        old_domain = getattr(old_host, "watch_domain", None)
        old_activity = getattr(old_host, "watch_activity", None)
        old_bandwidth = getattr(old_host, "watch_bandwidth", None)
        old_protocol = getattr(old_host, "watch_protocol", None)

        try:
            new_host.update_watch_context(
                domain=old_domain,
                activity=old_activity,
                bandwidth=old_bandwidth,
                protocol=old_protocol,
                source_ip=new_host.ip,
            )
        except Exception:
            pass

        with self.hosts_lock:
            if old_host in self.hosts:
                self.hosts[self.hosts.index(old_host)] = new_host
            else:
                return

        self.arp_spoofer.remove(old_host, restore=False)
        self.arp_spoofer.add(new_host)

        self.host_watcher.remove(old_host)
        self.host_watcher.add(new_host)

        self.limiter.replace(old_host, new_host)
        self.bandwidth_monitor.replace(old_host, new_host)

    def _monopoly_handler(self, args):
        """
        Handles 'monopoly' command-line argument
        Monopoly Mode: Instantly dedicate all network bandwidth to the attacker
        by blocking ALL detected hosts with optional whitelist (exclusions).

        Usage:
            monopoly on [--exclude ID1,ID2,...]
            monopoly off

        Features when ON:
        - Blocks all non-excluded hosts using ARP spoofing + iptables DROP
        - Active Kill: TCP RST/ICMP injection for instant connection termination
        - Auto-watch: Monitors blocked hosts for reconnection
        - MAC Tracking: Anti-evasion against IP address changes

        Features when OFF:
        - Restores network access for all previously blocked hosts
        - Cleans up ARP spoofing, iptables rules, packet injectors, and MAC tracking
        """
        # Validate state parameter
        state = args.state.lower()
        if state not in ("on", "off"):
            IO.error('invalid state. use "on" or "off".')
            return

        if state == "on":
            # ============ MONOPOLY ON: Block All (except exclusions) ============
            exclusion_list = set()

            # Parse exclusion list if provided
            if args.exclude:
                excluded_hosts = self._get_hosts_by_ids(args.exclude)
                if excluded_hosts is None:
                    return  # Error already displayed by _get_hosts_by_ids
                exclusion_list = set(excluded_hosts)

            # Thread-safe iteration through all hosts
            with self.hosts_lock:
                hosts_to_block = [
                    host for host in self.hosts if host not in exclusion_list
                ]

            if len(hosts_to_block) == 0:
                IO.error(
                    "no hosts available to block. run scan first or check exclusion list."
                )
                return

            # Block all non-excluded hosts with full attack suite
            blocked_count = 0
            for host in hosts_to_block:
                # Skip if already blocked to avoid duplicate operations
                if host.blocked:
                    continue

                # ARP Spoofer: Add host to spoofing list if not already spoofed
                if not host.spoofed:
                    self.arp_spoofer.add(host)

                # Limiter: Block traffic in both directions using iptables DROP rules
                self.limiter.block(host, Direction.BOTH)

                # Bandwidth Monitor: Track usage for forensics/verification
                self.bandwidth_monitor.add(host)

                # Host Watcher: Auto-detect reconnection attempts
                self.host_watcher.add(host)

                # MAC Tracking: Anti-evasion against IP address changes
                self._start_mac_tracking(host)

                blocked_count += 1

            # Display summary feedback
            exclusion_count = len(exclusion_list)
            IO.ok(
                "{}Monopoly Mode: ON{}".format(IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL)
            )
            IO.ok(
                "{}{}{} device(s) blocked (Kernel Drop Filter - Zero Overhead).".format(
                    IO.Fore.LIGHTYELLOW_EX, blocked_count, IO.Style.RESET_ALL
                )
            )

            if exclusion_count > 0:
                IO.ok(
                    "{}{}{} device(s) excluded from blocking.".format(
                        IO.Fore.LIGHTGREEN_EX, exclusion_count, IO.Style.RESET_ALL
                    )
                )

        elif state == "off":
            # ============ MONOPOLY OFF: Restore Network Access ============
            freed_count = 0

            # Thread-safe iteration through all hosts
            with self.hosts_lock:
                hosts_to_check = self.hosts.copy()

            for host in hosts_to_check:
                # Only free hosts that are currently blocked or limited
                if host.blocked or host.limited:
                    self._free_host(host)
                    freed_count += 1

            # Display summary feedback
            IO.ok(
                "{}Monopoly Mode: OFF{}".format(
                    IO.Fore.LIGHTGREEN_EX, IO.Style.RESET_ALL
                )
            )
            IO.ok(
                "{}{}{} device(s) restored to normal network access.".format(
                    IO.Fore.LIGHTYELLOW_EX, freed_count, IO.Style.RESET_ALL
                )
            )

    def _clear_handler(self, args):
        """
        Handler for the 'clear' command-line argument
        Clears the terminal window and re-prints the banner
        """
        IO.clear()
        IO.print(get_main_banner(self.version))
        self._print_help_reminder()

    def _help_handler(self, args):
        """
        Handles 'help' command-line argument
        Prints help message including commands and usage
        """
        spaces = " " * 35

        IO.print(
            """
{y}scan (--range [IP range]){r}{}scans for online hosts on your network.
{s}required to find the hosts you want to limit.
{b}{s}e.g.: scan
{s}      scan --range 192.168.178.1-192.168.178.50
{s}      scan --range 192.168.178.1/24{r}

{y}hosts (--force){r}{}lists all scanned hosts.
{s}contains host information, including IDs.

{y}limit [ID1,ID2,...] [rate]{r}{}limits bandwith of host(s) (uload/dload).
{y}      (--upload) (--download){r}{}{b}e.g.: limit 4 100kbit
{s}      limit 2,3,4 1gbit --download
{s}      limit all 200kbit --upload{r}

{y}block [ID1,ID2,...]{r}{}blocks internet access of host(s).
{y}      (--upload) (--download){r}{}{b}e.g.: block 3,2
{s}      block all --upload{r}

{y}free [ID1,ID2,...]{r}{}unlimits/unblocks host(s).
{b}{s}e.g.: free 3
{s}      free all{r}

{y}monopoly [on|off]{r}{}dedicates ALL bandwidth to you by blocking
{y}         (--exclude [ID1,ID2,...]){r}{}ALL hosts (with optional whitelist).
{b}{s}e.g.: monopoly on
{s}      monopoly on --exclude 2,5
{s}      monopoly off{r}

{y}add [IP] (--mac [MAC]){r}{}adds custom host to host list.
{s}mac resolved automatically.
{b}{s}e.g.: add 192.168.178.24
{s}      add 192.168.1.50 --mac 1c:fc:bc:2d:a6:37{r}

{y}monitor (--interval [time in ms]){r}{}monitors bandwidth usage of limited host(s).
{b}{s}e.g.: monitor --interval 600{r}

{y}analyze [ID1,ID2,...]{r}{}analyzes traffic of host(s) without limiting
{y}        (--duration [time in s]){r}{}to determine who uses how much bandwidth.
{b}{s}e.g.: analyze 2,3 --duration 120{r}

{y}watch{r}{}detects host reconnects with different IP.
{y}watch add [ID1,ID2,...]{r}{}adds host to the reconnection watchlist.
{b}{s}e.g.: watch add 3,4{r}
{y}watch remove [ID1,ID2,...]{r}{}removes host from the reconnection watchlist.
{b}{s}e.g.: watch remove all{r}
{y}watch set [attr] [value]{r}{}changes reconnect watch settings.
{b}{s}e.g.: watch set interval 120{r}

{y}clear{r}{}clears the terminal window.

{y}quit{r}{}quits the application.
            """.format(
                spaces[len("scan (--range [IP range])") :],
                spaces[len("hosts (--force)") :],
                spaces[len("limit [ID1,ID2,...] [rate]") :],
                spaces[len("      (--upload) (--download)") :],
                spaces[len("block [ID1,ID2,...]") :],
                spaces[len("      (--upload) (--download)") :],
                spaces[len("free [ID1,ID2,...]") :],
                spaces[len("monopoly [on|off]") :],
                spaces[len("         (--exclude [ID1,ID2,...])") :],
                spaces[len("add [IP] (--mac [MAC])") :],
                spaces[len("monitor (--interval [time in ms])") :],
                spaces[len("analyze [ID1,ID2,...]") :],
                spaces[len("        (--duration [time in s])") :],
                spaces[len("watch") :],
                spaces[len("watch add [ID1,ID2,...]") :],
                spaces[len("watch remove [ID1,ID2,...]") :],
                spaces[len("watch set [attr] [value]") :],
                spaces[len("clear") :],
                spaces[len("quit") :],
                y=IO.Fore.LIGHTYELLOW_EX,
                r=IO.Style.RESET_ALL,
                b=IO.Style.BRIGHT,
                s=spaces,
            )
        )

    def _quit_handler(self, args):
        self.interrupt_handler(False)
        self.stop()

    def _get_host_id(self, host, lock=True):
        ret = None

        if lock:
            self.hosts_lock.acquire()

        for i, host_ in enumerate(self.hosts):
            if host_ == host:
                ret = i
                break

        if lock:
            self.hosts_lock.release()

        return ret

    def _print_help_reminder(self):
        IO.print(
            "type {Y}help{R} or {Y}?{R} to show command information.".format(
                Y=IO.Fore.LIGHTYELLOW_EX, R=IO.Style.RESET_ALL
            )
        )

    def _get_hosts_by_ids(self, ids_string):
        if ids_string == "all":
            with self.hosts_lock:
                return self.hosts.copy()

        ids = ids_string.split(",")
        hosts = set()

        with self.hosts_lock:
            for id_ in ids:
                is_mac = netutils.validate_mac_address(id_)
                is_ip = netutils.validate_ip_address(id_)
                is_id_ = id_.isdigit()

                if not is_mac and not is_ip and not is_id_:
                    IO.error("invalid identifier(s): '{}'.".format(ids_string))
                    return

                if is_mac or is_ip:
                    found = False
                    for host in self.hosts:
                        if host.mac == id_.lower() or host.ip == id_:
                            found = True
                            hosts.add(host)
                            break
                    if not found:
                        IO.error(
                            "no host matching {}{}{}.".format(
                                IO.Fore.LIGHTYELLOW_EX, id_, IO.Style.RESET_ALL
                            )
                        )
                        return
                else:
                    id_ = int(id_)
                    if len(self.hosts) == 0 or id_ not in range(len(self.hosts)):
                        IO.error(
                            "no host with id {}{}{}.".format(
                                IO.Fore.LIGHTYELLOW_EX, id_, IO.Style.RESET_ALL
                            )
                        )
                        return
                    hosts.add(self.hosts[id_])

        return hosts

    def _parse_direction_args(self, args):
        direction = Direction.NONE

        if args.upload:
            direction |= Direction.OUTGOING
        if args.download:
            direction |= Direction.INCOMING

        return Direction.BOTH if direction == Direction.NONE else direction

    def _parse_iprange(self, range):
        try:
            if "-" in range:
                return list(netaddr.iter_iprange(*range.split("-")))
            else:
                return list(netaddr.IPNetwork(range))
        except netaddr.core.AddrFormatError:
            return

    def _free_host(self, host):
        """
        Stops ARP spoofing and unlimits host.
        Also stops any lingering packet injectors and MAC tracking for this host.

        NOTE: The Limiter's unlimit() method should have already stopped any hybrid
        blocking tasks, so _stop_packet_injector serves as a failsafe cleanup for
        any edge cases (e.g., legacy injectors from before the hybrid engine).
        """
        if host.blocked or host.limited:
            self.limiter.unlimit(host, Direction.BOTH)

        if host.spoofed:
            self.arp_spoofer.remove(host)

        if host.blocked or host.limited or host.spoofed or host.watched:
            self.bandwidth_monitor.remove(host)
            self.host_watcher.remove(host)

        # Stop MAC address tracking for this host
        self._stop_mac_tracking(host)

    def _start_mac_tracking(self, host):
        """
        Starts MAC address tracking for a blocked host.
        Monitors for IP address changes and automatically updates blocking.

        This is the anti-evasion feature that prevents devices from evading
        blocks by changing their IP address via DHCP renewal or static reassignment.
        """
        try:
            # Start the tracker if not already running
            # Checking if any hosts are being tracked
            if not self.mac_tracker._running:
                self.mac_tracker.start()

            # Add this host to the tracking list
            self.mac_tracker.add_host(host, self._mac_tracking_callback.on_ip_change)
        except Exception:
            # Silently fail - MAC tracking is a bonus feature
            pass

    def _stop_mac_tracking(self, host):
        """
        Stops MAC address tracking for a host.
        Thread-safe removal from tracker.
        """
        try:
            self.mac_tracker.remove_host(host)
        except Exception:
            pass

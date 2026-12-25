import time
import threading
from typing import Optional, Dict

from scapy.all import sniff, Ether, IP, UDP, DNS, DNSQR  # pylint: disable=no-name-in-module


class HostWatcher(object):
    def __init__(self, host_scanner, reconnection_callback, bandwidth_monitor=None):
        self._scanner = host_scanner
        self._reconnection_callback = reconnection_callback
        self._bandwidth_monitor = bandwidth_monitor
        self._hosts = {}
        self._host_ips = {}
        self._hosts_lock = threading.Lock()

        self._interval = 45  # scan interval in s
        self._iprange = None  # custom ip range to be watched
        self._settings_lock = threading.Lock()

        self._log_list = []
        self._log_list_lock = threading.Lock()

        self._running = False
        self._thread = None
        self._dns_thread = None
        self._stop_event = threading.Event()
        self._dns_stop_event = threading.Event()

    @property
    def interval(self):
        with self._settings_lock:
            return self._interval

    @interval.setter
    def interval(self, value):
        with self._settings_lock:
            self._interval = value

    @property
    def iprange(self):
        with self._settings_lock:
            return self._iprange

    @iprange.setter
    def iprange(self, value):
        with self._settings_lock:
            self._iprange = value

    @property
    def hosts(self):
        with self._hosts_lock:
            return set(self._hosts.values())

    @property
    def log_list(self):
        with self._log_list_lock:
            return self._log_list.copy()

    def add(self, host):
        with self._hosts_lock:
            self._hosts[host.mac] = host
            self._host_ips[host.mac] = host.ip

        host.watched = True

    def remove(self, host):
        with self._hosts_lock:
            self._hosts.pop(host.mac, None)
            self._host_ips.pop(host.mac, None)

        host.watched = False

    def record_reconnection(self, host, old_ip, new_ip):
        with self._hosts_lock:
            self._host_ips[host.mac] = new_ip

        try:
            host.mark_active()
            host.update_watch_context(source_ip=new_ip)
        except Exception:
            pass

        with self._log_list_lock:
            self._log_list.append(
                {
                    "host": host,
                    "old_ip": old_ip,
                    "new_ip": new_ip,
                    "time": time.strftime("%Y-%m-%d %H:%M %p"),
                }
            )

    def _format_bytes(self, byte_count: int) -> str:
        """Render bytes using the same human scale users expect in the dashboard."""
        if byte_count < 1024:
            return f"{byte_count}B"
        if byte_count < 1024 ** 2:
            return f"{byte_count // 1024}KB"
        if byte_count < 1024 ** 3:
            return f"{byte_count // (1024 ** 2)}MB"
        return f"{byte_count // (1024 ** 3)}GB"

    def _classify_domain_activity(self, domain: str) -> str:
        """Map common domains into a friendly activity label."""
        domain = (domain or "").lower()
        streaming = ("googlevideo.com", "youtube.com", "netflix.com", "twitch.tv", "spotify.com", "primevideo.com")
        gaming = ("moonton.com", "roblox.com", "steamcommunity.com", "steampowered.com", "epicgames.com", "riotgames.com", "garena.com")
        chat = ("discord.com", "whatsapp.net", "telegram.org", "messenger.com")

        if any(item in domain for item in streaming):
            return "Streaming"
        if any(item in domain for item in gaming):
            return "Gaming"
        if any(item in domain for item in chat):
            return "Chat"
        return "Browsing"

    def _get_bandwidth_snapshot(self, host) -> str:
        """Fetch a live bandwidth snapshot for a host."""
        try:
            if not self._bandwidth_monitor:
                return host.watch_bandwidth or "0B"

            stats = self._bandwidth_monitor.get(host)
            if not stats:
                return host.watch_bandwidth or "0B"

            total_bytes = int(stats.upload_total_size) + int(stats.download_total_size)
            return self._format_bytes(total_bytes)
        except Exception:
            return host.watch_bandwidth or "0B"

    def _update_host_watch_context(self, host, domain: str, source_ip: Optional[str] = None) -> None:
        """Persist live DNS + bandwidth context on the host object."""
        bandwidth = self._get_bandwidth_snapshot(host)
        activity = self._classify_domain_activity(domain)

        try:
            host.update_watch_context(
                domain=domain,
                bandwidth=bandwidth,
                activity=activity,
                protocol="DNS",
                source_ip=source_ip,
            )
        except Exception:
            pass

        with self._log_list_lock:
            self._log_list.append(
                {
                    "host": host,
                    "domain": domain,
                    "activity": activity,
                    "bandwidth": bandwidth,
                    "time": time.strftime("%Y-%m-%d %H:%M %p"),
                }
            )

    def _resolve_watch_host(self, packet, mac_lookup: Dict[str, object], ip_lookup: Dict[str, object]):
        """Find the watched host that generated the packet."""
        src_mac = None
        src_ip = None

        if packet.haslayer(Ether):
            src_mac = packet[Ether].src.lower()
        if packet.haslayer(IP):
            src_ip = packet[IP].src

        host = None
        if src_mac:
            host = mac_lookup.get(src_mac)
        if host is None and src_ip:
            host = ip_lookup.get(src_ip)
        return host

    def _extract_dns_query(self, packet) -> Optional[str]:
        """Extract the requested DNS domain from a packet."""
        try:
            if not packet.haslayer(DNS) or not packet.haslayer(UDP):
                return None

            dns_layer = packet[DNS]
            if getattr(dns_layer, "qr", 0) != 0:
                return None

            if packet.haslayer(DNSQR):
                qname = packet[DNSQR].qname
            elif getattr(dns_layer, "qd", None):
                qname = dns_layer.qd.qname
            else:
                return None

            if isinstance(qname, bytes):
                return qname.decode("utf-8", errors="ignore").rstrip(".")
            return str(qname).rstrip(".")
        except Exception:
            return None

    def start(self):
        if self._running:
            return

        thread = threading.Thread(target=self._watch, args=[], daemon=True)
        dns_thread = threading.Thread(target=self._dns_watch, args=[], daemon=True)

        self._running = True
        self._stop_event.clear()
        self._dns_stop_event.clear()
        self._thread = thread
        self._dns_thread = dns_thread
        thread.start()
        dns_thread.start()

    def stop(self):
        self._running = False
        self._stop_event.set()
        self._dns_stop_event.set()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=0.5)

        if self._dns_thread and self._dns_thread.is_alive():
            self._dns_thread.join(timeout=0.5)

        self._thread = None
        self._dns_thread = None

    def _watch(self):
        while self._running:
            if self._stop_event.is_set():
                break

            iprange = (
                self.iprange if self.iprange is not None else self._scanner.iprange
            )

            with self._hosts_lock:
                hosts = list(self._hosts.values())
                previous_ips = dict(self._host_ips)

            if len(hosts) > 0:
                current_hosts = self._scanner._active_scan_broadcast(
                    iprange, show_progress=False
                )
                current_by_mac = {host.mac: host for host in current_hosts}

                for host in hosts:
                    if self._stop_event.is_set():
                        break

                    new_host = current_by_mac.get(host.mac)
                    if new_host is None:
                        continue

                    old_ip = previous_ips.get(host.mac, host.ip)
                    if old_ip != new_host.ip:
                        self._reconnection_callback(host, new_host)
                        self.record_reconnection(new_host, old_ip, new_host.ip)

            if self._stop_event.wait(self.interval):
                break

    def _dns_watch(self):
        """Async-style DNS sniffer thread (scapy sniff with short timeout)."""
        while self._running and not self._dns_stop_event.is_set():
            with self._hosts_lock:
                watched_hosts = list(self._hosts.values())
                mac_lookup = {host.mac.lower(): host for host in watched_hosts}
                ip_lookup = {host.ip: host for host in watched_hosts}

            if not watched_hosts:
                if self._dns_stop_event.wait(0.25):
                    break
                continue

            try:
                sniff(
                    iface=self._scanner.interface,
                    prn=lambda pkt: self._process_dns_packet(pkt, mac_lookup, ip_lookup),
                    filter="udp port 53",
                    store=0,
                    timeout=0.25,
                )
            except Exception:
                if self._dns_stop_event.wait(0.25):
                    break

    def _process_dns_packet(self, packet, mac_lookup, ip_lookup):
        """Process DNS request packets for watched hosts."""
        if not self._running or self._dns_stop_event.is_set():
            return

        host = self._resolve_watch_host(packet, mac_lookup, ip_lookup)
        if host is None:
            return

        domain = self._extract_dns_query(packet)
        if not domain:
            return

        self._update_host_watch_context(host, domain, source_ip=packet[IP].src if packet.haslayer(IP) else None)

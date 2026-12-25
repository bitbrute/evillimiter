"""MainMenu rewritten for the new scanning/policy engine.

All handlers delegate to ``self.runtime`` (NetworkRuntime or a compatible
fake).  No direct component wiring — every kernel/state mutation goes
through the controller or policy manager.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, List, Optional, Sequence

import netaddr

from evillimiter.console.banner import get_main_banner
from evillimiter.console.io import IO
from evillimiter.menus.menu import CommandMenu
from evillimiter.networking.errors import PolicyApplyError, ScanError
from evillimiter.networking.host import Host, NameSource
from evillimiter.networking.host_registry import HostObservation
from evillimiter.networking.policy_model import (
    Direction,
    LimitProfile,
    PolicyKind,
    PolicySpec,
    parse_duration,
    parse_quota,
    parse_schedule,
)
from evillimiter.networking.scan import ScanOptions, ScanProfile
from evillimiter.networking.utils import BitRate, ByteValue


def _resolve_scan_profile(args) -> ScanProfile:
    """Map CLI flags to a ScanProfile, rejecting conflicts."""
    profile_arg = getattr(args, "profile", None)
    stealth = getattr(args, "stealth", False)
    passive = getattr(args, "passive", False)
    no_ipv6 = getattr(args, "no_ipv6", False)

    profiles = []
    if profile_arg:
        try:
            profiles.append(ScanProfile(profile_arg.lower()))
        except ValueError:
            IO.error("invalid scan profile: '{}'".format(profile_arg))
            raise ScanError("invalid scan profile: '{}'".format(profile_arg))
    if stealth:
        profiles.append(ScanProfile.STEALTH)
    if passive:
        profiles.append(ScanProfile.PASSIVE)

    if len(profiles) > 1:
        names = ", ".join(p.value for p in profiles)
        IO.error("conflicting scan flags: {}".format(names))
        raise ScanError("conflicting scan flags: {}".format(names))

    profile = profiles[0] if profiles else ScanProfile.BALANCED
    return profile


def _build_scan_options(args, gateway_ip: str, include_ipv6: bool = True) -> ScanOptions:
    """Translate CLI arguments into a ScanOptions object."""
    iprange = getattr(args, "iprange", None)
    duration = getattr(args, "duration", None)
    max_hosts = getattr(args, "max_hosts", None)
    no_background = getattr(args, "no_background", False)

    if duration is not None:
        try:
            duration_val = float(duration)
        except (ValueError, TypeError):
            IO.error("invalid --duration: '{}'".format(duration))
            raise ScanError("invalid --duration")
        if duration_val < 0:
            IO.error("--duration must be non-negative")
            raise ScanError("--duration must be non-negative")
    else:
        duration_val = 5.0

    max_hosts_val: Optional[int] = None
    if max_hosts is not None:
        try:
            max_hosts_val = int(max_hosts)
        except (ValueError, TypeError):
            IO.error("invalid --max-hosts: '{}'".format(max_hosts))
            raise ScanError("invalid --max-hosts")
        if max_hosts_val <= 0:
            IO.error("--max-hosts must be positive")
            raise ScanError("--max-hosts must be positive")

    profile = _resolve_scan_profile(args)
    no_fingerprint = getattr(args, "no_fingerprint", False)
    include_v6 = not getattr(args, "no_ipv6", False)

    return ScanOptions(
        iprange=iprange,
        profile=profile,
        fingerprint=not no_fingerprint,
        include_ipv6=include_v6,
        passive_duration=duration_val,
        max_hosts=max_hosts_val if max_hosts_val else ScanOptions().max_hosts,
        show_progress=not getattr(args, "json", False) and not getattr(args, "no_progress", False),
        background=not no_background,
    )


class MainMenu(CommandMenu):
    """Interactive menu bound to a NetworkRuntime."""

    def __init__(
        self,
        version: str,
        interface: str,
        gateway_ip: str,
        gateway_mac: str,
        netmask: Optional[str],
        cleanup_mgr=None,
        attacker_ip: Optional[str] = None,
        runtime: Optional[Any] = None,
    ) -> None:
        super().__init__()
        self.prompt = "({}Main{}) >>> ".format(IO.Style.BRIGHT, IO.Style.RESET_ALL)

        # --- register subparsers ---
        self._register_scan_parser()
        self._register_hosts_parser()
        self._register_limit_parser()
        self._register_block_parser()
        self._register_free_parser()
        self._register_add_parser()
        self._register_monitor_parser()
        self._register_analyze_parser()
        self._register_watch_parser()
        self._register_monopoly_parser()
        self._register_whitelist_parser()
        self._register_group_parser()
        self._register_undo_parser()
        self._register_audit_parser()
        self.parser.add_subparser("clear", self._clear_handler)
        self.parser.add_subparser("help", self._help_handler)
        self.parser.add_subparser("?", self._help_handler)
        self.parser.add_subparser("quit", self._quit_handler)
        self.parser.add_subparser("exit", self._quit_handler)

        # --- store references ---
        self.version = version
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac
        self.netmask = netmask
        self.attacker_ip = attacker_ip
        self.cleanup_mgr = cleanup_mgr

        # Resolve or build runtime
        if runtime is None:
            from evillimiter.networking.runtime import NetworkRuntime
            try:
                runtime = NetworkRuntime.create(
                    interface,
                    gateway_ip,
                    gateway_mac,
                    attacker_ip,
                )
            except Exception as exc:
                IO.error("failed to build network runtime: {}".format(exc))
                runtime = None
        self.runtime = runtime

        # Internal state
        self._hosts_lock = threading.Lock()
        self._shutdown_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Subparser registration
    # ------------------------------------------------------------------

    def _register_scan_parser(self) -> None:
        p = self.parser.add_subparser("scan", self._scan_handler)
        p.add_parameterized_flag("--range", "iprange")
        p.add_parameterized_flag("--profile", "profile")
        p.add_flag("--stealth", "stealth")
        p.add_flag("--passive", "passive")
        p.add_flag("--no-fingerprint", "no_fingerprint")
        p.add_flag("--no-ipv6", "no_ipv6")
        p.add_parameterized_flag("--duration", "duration")
        p.add_parameterized_flag("--max-hosts", "max_hosts")
        p.add_flag("--no-background", "no_background")
        p.add_flag("--json", "json")
        p.add_flag("--no-progress", "no_progress")

    def _register_hosts_parser(self) -> None:
        p = self.parser.add_subparser("hosts", self._hosts_handler)
        p.add_flag("--force", "force")
        p.add_flag("--json", "json")

    def _register_limit_parser(self) -> None:
        p = self.parser.add_subparser("limit", self._limit_handler)
        p.add_parameter("id")
        p.add_parameter("rate")
        p.add_flag("--upload", "upload")
        p.add_flag("--download", "download")
        p.add_parameterized_flag("--duration", "duration")
        p.add_flag("--persist", "persist")
        p.add_parameterized_flag("--profile", "profile")
        p.add_parameterized_flag("--quota", "quota")
        p.add_parameterized_flag("--schedule", "schedule")

    def _register_block_parser(self) -> None:
        p = self.parser.add_subparser("block", self._block_handler)
        p.add_parameter("id")
        p.add_flag("--upload", "upload")
        p.add_flag("--download", "download")
        p.add_parameterized_flag("--duration", "duration")
        p.add_flag("--persist", "persist")
        p.add_parameterized_flag("--schedule", "schedule")

    def _register_free_parser(self) -> None:
        p = self.parser.add_subparser("free", self._free_handler)
        p.add_parameter("id")
        p.add_flag("--upload", "upload")
        p.add_flag("--download", "download")

    def _register_add_parser(self) -> None:
        p = self.parser.add_subparser("add", self._add_handler)
        p.add_parameter("ip")
        p.add_parameterized_flag("--mac", "mac")
        p.add_parameterized_flag("--name", "name")

    def _register_monitor_parser(self) -> None:
        p = self.parser.add_subparser("monitor", self._monitor_handler)
        p.add_parameterized_flag("--interval", "interval")

    def _register_analyze_parser(self) -> None:
        p = self.parser.add_subparser("analyze", self._analyze_handler)
        p.add_parameter("id")
        p.add_parameterized_flag("--duration", "duration")

    def _register_watch_parser(self) -> None:
        watch = self.parser.add_subparser("watch", self._watch_handler)
        watch_add = watch.add_subparser("add", self._watch_add_handler)
        watch_add.add_parameter("id")
        watch_remove = watch.add_subparser("remove", self._watch_remove_handler)
        watch_remove.add_parameter("id")

    def _register_monopoly_parser(self) -> None:
        p = self.parser.add_subparser("monopoly", self._monopoly_handler)
        p.add_parameter("state")
        p.add_parameterized_flag("--exclude", "exclude")

    def _register_whitelist_parser(self) -> None:
        p = self.parser.add_subparser("whitelist", self._whitelist_handler)
        wl_add = p.add_subparser("add", self._whitelist_add_handler)
        wl_add.add_parameter("target")
        wl_remove = p.add_subparser("remove", self._whitelist_remove_handler)
        wl_remove.add_parameter("target")
        wl_list = p.add_subparser("list", self._whitelist_list_handler)

    def _register_group_parser(self) -> None:
        p = self.parser.add_subparser("group", self._group_handler)
        g_create = p.add_subparser("create", self._group_create_handler)
        g_create.add_parameter("name")
        g_delete = p.add_subparser("delete", self._group_delete_handler)
        g_delete.add_parameter("name")
        g_add = p.add_subparser("add", self._group_add_handler)
        g_add.add_parameter("name")
        g_add.add_parameter("ids")
        g_remove = p.add_subparser("remove", self._group_remove_handler)
        g_remove.add_parameter("name")
        g_remove.add_parameter("ids")
        g_list = p.add_subparser("list", self._group_list_handler)

    def _register_undo_parser(self) -> None:
        self.parser.add_subparser("undo", self._undo_handler)

    def _register_audit_parser(self) -> None:
        p = self.parser.add_subparser("audit", self._audit_handler)
        p.add_parameterized_flag("--limit", "limit")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _registry_snapshot(self) -> List[Host]:
        """Return current registry hosts sorted by address."""
        rt = self.runtime
        hosts = list(rt.registry.snapshot())
        return sorted(hosts, key=lambda h: (h.ip or "", h.mac))

    def _resolve_targets(self, ids_string: str) -> Sequence[Host]:
        """Resolve an ID string (comma-separated) to a list of Hosts.

        Supports: numeric ID, IP, MAC, @group, "all".
        """
        if ids_string == "all":
            return self._registry_snapshot()

        ids = ids_string.split(",")
        found: List[Host] = []
        snapshot = self._registry_snapshot()

        for id_ in ids:
            id_ = id_.strip()
            if not id_:
                continue
            if id_ == "all":
                found.extend(snapshot)
                continue
            # Group
            if id_.startswith("@"):
                group_name = id_[1:]
                try:
                    expanded = self.runtime.policy_manager.expand_targets(
                        [id_], snapshot
                    )
                    found.extend(expanded)
                except Exception:
                    IO.error("unknown group: {}".format(group_name))
                    return []
                continue
            # Numeric ID
            if id_.isdigit():
                idx = int(id_)
                if idx >= len(snapshot):
                    IO.error("no host with id {}".format(idx))
                    return []
                found.append(snapshot[idx])
                continue
            # IP or MAC
            if netaddr.valid_ipv4(id_) or netaddr.valid_ipv6(id_):
                match = [
                    h for h in snapshot
                    if h.ip == id_ or any(a.address == id_ for a in h.addresses)
                ]
                if not match:
                    IO.error("no host matching {}".format(id_))
                    return []
                found.extend(match)
                continue
            import re
            mac_re = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
            if mac_re.match(id_):
                match = [h for h in snapshot if h.mac == id_.lower()]
                if not match:
                    IO.error("no host matching {}".format(id_))
                    return []
                found.extend(match)
                continue
            IO.error("invalid identifier: '{}'".format(id_))
            return []
        return found

    def _direction_from_args(self, args) -> Direction:
        direction = Direction.NONE
        if getattr(args, "upload", False):
            direction |= Direction.OUTGOING
        if getattr(args, "download", False):
            direction |= Direction.INCOMING
        if direction == Direction.NONE:
            direction = Direction.BOTH
        return direction

    def _build_spec(
        self,
        kind: PolicyKind,
        rate: Optional[str] = None,
        profile: Optional[str] = None,
        duration: Optional[str] = None,
        quota: Optional[str] = None,
        schedule: Optional[str] = None,
    ) -> PolicySpec:
        """Build a PolicySpec from CLI argument strings."""
        spec_kind = kind
        spec_rate = None
        spec_profile = LimitProfile.SHAPE
        expires_at = None
        quota_bytes = None
        schedule_win = None

        if rate is not None:
            try:
                spec_rate = BitRate.from_rate_string(rate)
            except Exception:
                IO.error("invalid rate: '{}'".format(rate))
                raise ScanError("invalid rate")

        if profile is not None:
            try:
                spec_profile = LimitProfile(profile.lower())
            except ValueError:
                IO.error("invalid limit profile: '{}'".format(profile))
                raise ScanError("invalid limit profile")

        if duration is not None:
            try:
                expires_at = parse_duration(duration, now=time.time())
            except ValueError as exc:
                IO.error("invalid --duration: {}".format(exc))
                raise ScanError(str(exc))

        if quota is not None:
            try:
                quota_bytes = parse_quota(quota)
            except ValueError as exc:
                IO.error("invalid --quota: {}".format(exc))
                raise ScanError(str(exc))

        if schedule is not None:
            try:
                schedule_win = parse_schedule(schedule)
            except ValueError as exc:
                IO.error("invalid --schedule: {}".format(exc))
                raise ScanError(str(exc))

        return PolicySpec(
            kind=spec_kind,
            rate=spec_rate if spec_kind is PolicyKind.LIMIT else None,
            profile=spec_profile if spec_kind is PolicyKind.LIMIT else LimitProfile.SHAPE,
            expires_at=expires_at,
            quota_bytes=quota_bytes,
            schedule=schedule_win,
        )

    # ------------------------------------------------------------------
    # Command handlers
    # ------------------------------------------------------------------

    def _scan_handler(self, args) -> None:
        """Run a scan and merge results into the registry."""
        rt = self.runtime
        if rt is None:
            IO.error("network runtime unavailable")
            return

        try:
            options = _build_scan_options(args, self.gateway_ip)
        except ScanError:
            return

        try:
            result = rt.scanner.scan(options)
        except ScanError as exc:
            IO.error("scan failed: {}".format(exc))
            return
        except Exception as exc:
            IO.error("scan error: {}".format(exc))
            return

        # Merge discovered hosts into the registry (does NOT free existing hosts)
        for host in result.hosts:
            if host.ip == self.gateway_ip:
                continue
            obs = HostObservation(
                mac=host.mac,
                addresses=tuple(host.addresses),
                name=host.name,
                name_source=host.name_source,
                vendor=host.vendor,
                observed_at=host.last_seen,
            )
            rt.registry.observe(obs)

        if getattr(args, "json", False):
            data = {
                "hosts": [h.to_public_dict() for h in result.hosts],
                "stats": {
                    "answered": result.stats.answered,
                    "cancelled": result.stats.cancelled,
                    "truncated": result.stats.truncated,
                    "duration_seconds": round(result.stats.duration_seconds, 3),
                    "ipv6_skipped_reason": result.stats.ipv6_skipped_reason,
                },
                "schema_version": 1,
            }
            IO.print(json.dumps(data))
        else:
            IO.ok(
                "{}{}{} hosts discovered ({} answered).".format(
                    IO.Fore.LIGHTYELLOW_EX,
                    len(result.hosts),
                    IO.Style.RESET_ALL,
                    result.stats.answered,
                )
            )

    def _hosts_handler(self, args) -> None:
        """List current registry hosts with policy state."""
        hosts = self._registry_snapshot()

        if getattr(args, "json", False):
            data = []
            for idx, h in enumerate(hosts):
                upload_spec = h.policy_for(Direction.OUTGOING)
                download_spec = h.policy_for(Direction.INCOMING)
                data.append({
                    "id": idx,
                    "ipv4": [a.address for a in h.ipv4_addresses],
                    "ipv6": [a.address for a in h.ipv6_addresses],
                    "mac": h.mac,
                    "name": h.name,
                    "name_source": h.name_source.value if h.name_source else None,
                    "vendor": h.vendor,
                    "randomized": h.randomized_mac,
                    "state": h.state.value,
                    "upload_policy": upload_spec.kind.value,
                    "download_policy": download_spec.kind.value,
                })
            IO.print(json.dumps(data))
            return

        # Table display
        rows = [[
            "{}ID{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}IP{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}IPv6{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}MAC{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Name (source){}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Vendor{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Randomized{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}State{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Policy (up/dn){}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for idx, h in enumerate(hosts):
            name_str = "{} ({})".format(
                h.name or "-",
                h.name_source.value if h.name_source else "-",
            )
            up_spec = h.policy_for(Direction.OUTGOING)
            dn_spec = h.policy_for(Direction.INCOMING)
            policy_str = "{}/{}".format(up_spec.kind.value, dn_spec.kind.value)
            rows.append([
                str(idx),
                h.ip or "-",
                ", ".join(a.address for a in h.ipv6_addresses) or "-",
                h.mac,
                name_str,
                h.vendor or "-",
                str(h.randomized_mac).lower(),
                h.state.value,
                policy_str,
            ])

        from terminaltables import SingleTable
        table = SingleTable(rows, "Hosts")
        if not getattr(args, "force", False) and not table.ok:
            IO.error(
                "table too wide; use --force to override."
            )
            return
        IO.spacer()
        IO.print(table.table)
        IO.spacer()

    def _limit_handler(self, args) -> None:
        """Apply a limit policy to the target host(s)."""
        targets = self._resolve_targets(args.id)
        if not targets:
            return
        direction = self._direction_from_args(args)

        try:
            spec = self._build_spec(
                kind=PolicyKind.LIMIT,
                rate=args.rate,
                profile=getattr(args, "profile", None),
                duration=getattr(args, "duration", None),
                quota=getattr(args, "quota", None),
                schedule=getattr(args, "schedule", None),
            )
        except ScanError:
            return

        try:
            self.runtime.policy_manager.apply_command(
                targets, direction, spec, persist=getattr(args, "persist", False),
            )
        except PolicyApplyError as exc:
            IO.error("limit failed: {}".format(exc))
            return

        IO.ok(
            "limited {} host(s) to {} ({})".format(
                len(targets),
                args.rate,
                direction.pretty_direction(),
            )
        )

    def _block_handler(self, args) -> None:
        """Block internet access for the target host(s)."""
        targets = self._resolve_targets(args.id)
        if not targets:
            return
        direction = self._direction_from_args(args)

        try:
            spec = self._build_spec(
                kind=PolicyKind.BLOCK,
                duration=getattr(args, "duration", None),
                schedule=getattr(args, "schedule", None),
            )
        except ScanError:
            return

        try:
            self.runtime.policy_manager.apply_command(
                targets, direction, spec, persist=getattr(args, "persist", False),
            )
        except PolicyApplyError as exc:
            IO.error("block failed: {}".format(exc))
            return

        IO.ok(
            "blocked {} host(s) ({})".format(
                len(targets),
                direction.pretty_direction(),
            )
        )

    def _free_handler(self, args) -> None:
        """Remove policy from the target host(s)."""
        targets = self._resolve_targets(args.id)
        if not targets:
            return
        direction = self._direction_from_args(args)

        try:
            self.runtime.policy_manager.clear_command(targets, direction)
        except PolicyApplyError as exc:
            IO.error("free failed: {}".format(exc))
            return

        IO.ok("freed {} host(s)".format(len(targets)))

    def _add_handler(self, args) -> None:
        """Manually add a host to the registry."""
        import ipaddress
        import re

        ip = args.ip
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            IO.error("invalid IP address: '{}'".format(ip))
            return

        mac = getattr(args, "mac", None)
        if mac is None:
            from evillimiter.networking.utils import get_mac_by_ip
            mac = get_mac_by_ip(self.interface, ip)
            if mac is None:
                IO.error(
                    "unable to resolve MAC for {}; specify with --mac".format(ip)
                )
                return
        else:
            mac_re = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
            if not mac_re.match(mac):
                IO.error("invalid MAC address: '{}'".format(mac))
                return

        name = getattr(args, "name", None)
        name_source = NameSource.MANUAL if name else None

        from evillimiter.networking.policy_model import HostAddress
        obs = HostObservation(
            mac=mac.lower(),
            addresses=(HostAddress(4, ip),),
            name=name,
            name_source=name_source,
        )
        self.runtime.registry.observe(obs)
        IO.ok("host {} ({}) added{}".format(ip, mac, " as '{}'".format(name) if name else ""))

    def _monitor_handler(self, args) -> None:
        """Display bandwidth for currently monitored hosts (uses snapshot, no reset)."""
        interval_str = getattr(args, "interval", None)
        interval = 0.5
        if interval_str is not None:
            try:
                interval = float(interval_str) / 1000.0  # ms → s
            except (ValueError, TypeError):
                IO.error("invalid --interval: '{}'".format(interval_str))
                return
            if interval <= 0:
                IO.error("--interval must be positive (ms)")
                return

        try:
            from evillimiter.networking.monitor_ui import run_monitor_ui
            run_monitor_ui(self.runtime, interval)
        except ImportError:
            # Fallback: print a one-shot snapshot
            self._monitor_fallback(interval)
        except Exception as exc:
            IO.error("monitor error: {}".format(exc))

    def _monitor_fallback(self, interval: float) -> None:
        """Print a one-shot bandwidth snapshot when curses is unavailable."""
        import time as _time
        from terminaltables import SingleTable
        hosts = self._registry_snapshot()
        rows = [[
            "{}ID{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}IP{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Current (↑/↓){}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Total (↑/↓){}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for idx, h in enumerate(hosts):
            snap = self.runtime.monitor.snapshot(h)
            if snap is None:
                continue
            rows.append([
                str(idx),
                h.ip or "-",
                "↑ {} / ↓ {}".format(snap.upload_rate, snap.download_rate),
                "↑ {} / ↓ {}".format(snap.upload_total, snap.download_total),
            ])
        table = SingleTable(rows, "Bandwidth")
        IO.print(table.table)

    def _analyze_handler(self, args) -> None:
        """Analyze bandwidth usage of target hosts over a duration."""
        targets = self._resolve_targets(args.id)
        if not targets:
            IO.error("no hosts to analyze")
            return

        duration_str = getattr(args, "duration", "30")
        try:
            duration = int(duration_str)
        except (ValueError, TypeError):
            IO.error("invalid --duration: '{}'".format(duration_str))
            return
        if duration <= 0:
            IO.error("--duration must be positive")
            return

        # Register targets so the monitor tracks them
        for h in targets:
            self.runtime.monitor.add(h)
            try:
                self.runtime.tracker.add_host(h, self._on_ip_change)
            except Exception:
                pass

        prev = {h: self.runtime.monitor.snapshot(h) for h in targets}
        IO.ok("analyzing {} host(s) for {}s...".format(len(targets), duration))
        time.sleep(duration)

        from evillimiter.console.chart import BarChart
        upload_chart = BarChart(max_bar_length=29)
        download_chart = BarChart(max_bar_length=29)

        for idx, h in enumerate(targets):
            cur = self.runtime.monitor.snapshot(h)
            prev_snap = prev[h]
            if cur is None or prev_snap is None:
                continue
            up_delta = max(0, cur.upload_total - prev_snap.upload_total)
            dn_delta = max(0, cur.download_total - prev_snap.download_total)
            label = "{} ({})".format(idx, h.ip or h.mac)
            upload_chart.add_value(up_delta, label, up_delta)
            download_chart.add_value(dn_delta, label, dn_delta)

        # Cleanup: remove from monitor/tracker
        for h in targets:
            self.runtime.monitor.remove(h)
            self.runtime.tracker.remove_host(h)

        from terminaltables import SingleTable
        up_table = SingleTable([[upload_chart.get()]], "Upload (delta)")
        dn_table = SingleTable([[download_chart.get()]], "Download (delta)")
        up_table.inner_heading_row_border = False
        dn_table.inner_heading_row_border = False
        IO.spacer()
        IO.print(up_table.table)
        IO.print(dn_table.table)
        IO.spacer()

    def _watch_handler(self, args) -> None:
        """Show current watchlist state."""
        from terminaltables import SingleTable
        watcher = self.runtime.watcher
        watched = list(watcher._watched.keys()) if hasattr(watcher, "_watched") else []

        rows = [[
            "{}MAC{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}State{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for mac in watched:
            rows.append([mac, "watched"])

        table = SingleTable(rows, "Watchlist")
        IO.spacer()
        IO.print(table.table)
        IO.spacer()

    def _watch_add_handler(self, args) -> None:
        targets = self._resolve_targets(args.id)
        if not targets:
            return
        for h in targets:
            self.runtime.watcher.add(h)
        IO.ok("added {} host(s) to watchlist".format(len(targets)))

    def _watch_remove_handler(self, args) -> None:
        targets = self._resolve_targets(args.id)
        if not targets:
            return
        for h in targets:
            self.runtime.watcher.remove(h)
        IO.ok("removed {} host(s) from watchlist".format(len(targets)))

    def _monopoly_handler(self, args) -> None:
        state = args.state.lower()
        if state not in ("on", "off"):
            IO.error('invalid state. use "on" or "off".')
            return

        excludes: Sequence[str] = ()
        if state == "on" and getattr(args, "exclude", None):
            excl_hosts = self._resolve_targets(args.exclude)
            if excl_hosts:
                excludes = tuple(h.mac for h in excl_hosts)

        self.runtime.policy_manager.set_monopoly(state == "on", excludes)
        IO.ok("monopoly {}{}".format(state, " (excl: {})".format(len(excludes)) if excludes else ""))

    def _whitelist_handler(self, args) -> None:
        pass  # subparser handles

    def _whitelist_add_handler(self, args) -> None:
        import ipaddress, re
        target = args.target
        mac_re = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
        if mac_re.match(target):
            entry = self._make_whitelist_entry("mac", target.lower())
        else:
            try:
                ipaddress.ip_address(target)
                entry = self._make_whitelist_entry("ip", target)
            except ValueError:
                IO.error("invalid whitelist target: '{}'".format(target))
                return
        self.runtime.policy_manager.whitelist_add(entry)
        IO.ok("whitelist added: {}".format(target))

    def _whitelist_remove_handler(self, args) -> None:
        import ipaddress, re
        target = args.target
        mac_re = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
        if mac_re.match(target):
            entry = self._make_whitelist_entry("mac", target.lower())
        else:
            try:
                ipaddress.ip_address(target)
                entry = self._make_whitelist_entry("ip", target)
            except ValueError:
                IO.error("invalid whitelist target: '{}'".format(target))
                return
        self.runtime.policy_manager.whitelist_remove(entry)
        IO.ok("whitelist removed: {}".format(target))

    def _whitelist_list_handler(self, args) -> None:
        entries = self.runtime.policy_manager.whitelist_list()
        if not entries:
            IO.ok("whitelist is empty")
            return
        from terminaltables import SingleTable
        rows = [[
            "{}Kind{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Value{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for e in entries:
            rows.append([e.kind, e.value])
        table = SingleTable(rows, "Whitelist")
        IO.print(table.table)

    def _make_whitelist_entry(self, kind: str, value: str):
        from evillimiter.networking.policy_store import WhitelistEntry
        return WhitelistEntry(kind=kind, value=value)

    def _group_handler(self, args) -> None:
        pass  # subparser handles

    def _group_create_handler(self, args) -> None:
        try:
            self.runtime.policy_manager.group_create(args.name)
            IO.ok("group '{}' created".format(args.name))
        except Exception as exc:
            IO.error("group create failed: {}".format(exc))

    def _group_delete_handler(self, args) -> None:
        try:
            self.runtime.policy_manager.group_delete(args.name)
            IO.ok("group '{}' deleted".format(args.name))
        except Exception as exc:
            IO.error("group delete failed: {}".format(exc))

    def _group_add_handler(self, args) -> None:
        ids_str = getattr(args, "ids", None)
        if not ids_str:
            IO.error("no IDs specified")
            return
        targets = self._resolve_targets(ids_str)
        if not targets:
            return
        macs = [h.mac for h in targets]
        try:
            self.runtime.policy_manager.group_add(args.name, macs)
            IO.ok("added {} to group '{}'".format(len(macs), args.name))
        except Exception as exc:
            IO.error("group add failed: {}".format(exc))

    def _group_remove_handler(self, args) -> None:
        ids_str = getattr(args, "ids", None)
        if not ids_str:
            IO.error("no IDs specified")
            return
        targets = self._resolve_targets(ids_str)
        if not targets:
            return
        macs = [h.mac for h in targets]
        try:
            self.runtime.policy_manager.group_remove(args.name, macs)
            IO.ok("removed {} from group '{}'".format(len(macs), args.name))
        except Exception as exc:
            IO.error("group remove failed: {}".format(exc))

    def _group_list_handler(self, args) -> None:
        groups = self.runtime.policy_manager.group_list()
        if not groups:
            IO.ok("no groups defined")
            return
        from terminaltables import SingleTable
        rows = [[
            "{}Group{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Members{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for name, macs in groups.items():
            rows.append([name, ", ".join(macs) if macs else "(empty)"])
        table = SingleTable(rows, "Groups")
        IO.print(table.table)

    def _undo_handler(self, args) -> None:
        try:
            did_undo = self.runtime.policy_manager.undo()
            if did_undo:
                IO.ok("policy change undone")
            else:
                IO.ok("nothing to undo")
        except Exception as exc:
            IO.error("undo failed: {}".format(exc))

    def _audit_handler(self, args) -> None:
        limit = getattr(args, "limit", None)
        limit_val = int(limit) if limit is not None else 50
        try:
            entries = self.runtime.policy_manager.audit(limit=limit_val)
        except Exception as exc:
            IO.error("audit failed: {}".format(exc))
            return
        if not entries:
            IO.ok("audit log is empty")
            return
        from terminaltables import SingleTable
        rows = [[
            "{}Time{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Action{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Target{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Policy{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
            "{}Result{}".format(IO.Style.BRIGHT, IO.Style.RESET_ALL),
        ]]
        for e in entries:
            rows.append([
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("ts", 0))),
                e.get("action", "?"),
                e.get("target", "?"),
                e.get("policy", "?"),
                e.get("result", "?"),
            ])
        table = SingleTable(rows, "Audit (last {})".format(limit_val))
        IO.print(table.table)

    def _on_ip_change(self, host, old_ip: str, new_ip: str) -> None:
        """Tracker callback: ENQUEUE a reconcile via the controller (Task 18 E7)."""
        try:
            self.runtime.controller.enqueue(
                lambda: self._reconcile_ip_change(host, old_ip, new_ip)
            )
        except Exception:
            pass

    def _reconcile_ip_change(self, host, old_ip: str, new_ip: str) -> None:
        """Worker-thread reconcile for a tracker-observed IP change."""
        from evillimiter.networking.policy_model import HostAddress
        old_addrs = [HostAddress(4, old_ip)] if old_ip else []
        new_addrs = [HostAddress(4, new_ip)] if new_ip else []
        self.runtime.controller.handle_addresses_changed(host, old_addrs, new_addrs)
        # Update the registry observation
        obs = HostObservation(mac=host.mac, addresses=tuple(new_addrs), observed_at=time.time())
        self.runtime.registry.observe(obs)

    # ------------------------------------------------------------------
    # Existing handlers (unchanged behaviour)
    # ------------------------------------------------------------------

    def _clear_handler(self, args) -> None:
        IO.clear()
        IO.print(get_main_banner(self.version))
        self._print_help_reminder()

    def _help_handler(self, args) -> None:
        IO.print(self._help_text())

    def _quit_handler(self, args) -> None:
        self.interrupt_handler(False)
        self.stop()

    def interrupt_handler(self, ctrl_c: bool = True) -> None:
        if ctrl_c:
            IO.spacer()
        IO.ok("cleaning up... stand by...")
        self._shutdown_runtime()

    def _shutdown_runtime(self) -> None:
        with self._shutdown_lock:
            if self.runtime is not None and not getattr(self.runtime, "_shut_down", False):
                try:
                    self.runtime.shutdown()
                except Exception:
                    pass

    def _print_help_reminder(self) -> None:
        IO.print(
            "type {Y}help{R} or {Y}?{R} to show command information.".format(
                Y=IO.Fore.LIGHTYELLOW_EX, R=IO.Style.RESET_ALL
            )
        )

    def _help_text(self) -> str:
        return """
{y}scan [--range RANGE] [--profile PROFILE] [--stealth] [--passive] [--no-fingerprint]
        [--no-ipv6] [--duration SEC] [--max-hosts N] [--no-background] [--json]{r}
    Scans for hosts and merges results into the registry.
    --stealth = --profile stealth, --passive = --profile passive.
    Conflicting profile flags error.

{y}hosts [--force] [--json]{r}
    Lists current registry hosts with policy state.

{y}limit ID|@GROUP RATE [--upload|--download] [--duration DUR] [--persist]
       [--profile shape|stealth] [--quota SIZE] [--schedule SPEC]{r}
    Limits bandwidth for target host(s).

{y}block ID|@GROUP [--upload|--download] [--duration DUR] [--persist] [--schedule SPEC]{r}
    Blocks internet access for target host(s).

{y}free ID|@GROUP [--upload|--download]{r}
    Removes policy from target host(s).

{y}add IP [--mac MAC] [--name NAME]{r}
    Manually adds a host to the registry.

{y}monitor [--interval MS]{r}
    Shows live bandwidth for monitored hosts.

{y}analyze ID [--duration SEC]{r}
    Analyzes bandwidth usage over a time window.

{y}watch [--add|--remove ID]{r}
    Manage the reconnection watchlist.

{y}monopoly on [--exclude IDs] | monopoly off{r}
    Block all non-excluded hosts.

{y}whitelist add|remove MAC|IP | whitelist list{r}
    Manage the protected whitelist (persisted).

{y}group create|delete|add|remove|list NAME [IDs]{r}
    Manage host groups (persisted).

{y}undo{r}
    Undo the last policy change.

{y}audit [--limit N]{r}
    Show the audit log.

{y}clear{r}{}{y}help / ?{r}{}{y}quit / exit{r}
""".format(
            y=IO.Fore.LIGHTYELLOW_EX,
            r=IO.Style.RESET_ALL,
            **{"{}": " " * 4}
        )

    # ------------------------------------------------------------------
    # Preflight
    # ------------------------------------------------------------------

    def _run_preflight(self) -> bool:
        """Run preflight checks; return True if ok, False otherwise."""
        if self.runtime is None:
            IO.error("network runtime unavailable")
            return False
        report = self.runtime.preflight()
        if not report.ok:
            for msg in report.messages:
                IO.warning(msg)
            IO.error(
                "preflight failed: missing tools: {}".format(
                    ", ".join(report.missing_tools)
                )
            )
            return False
        return True

    def start(self) -> None:
        """Start the menu input loop after runtime startup."""
        if self.runtime is not None:
            self._run_preflight()
            self.runtime.start()
        self._print_help_reminder()
        super().start()

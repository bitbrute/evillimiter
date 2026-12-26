# Scanning & Blocking Overhaul — Design

Date: 2026-12-25
Status: Draft for approval (no product code changed)
Scope: `evillimiter/networking/*`, `evillimiter/menus/*`, `evillimiter/evillimiter.py`, `evillimiter/console/shell_optimized.py`

## 1. Intent

Make discovery, identity tracking, blocking, limiting, and cleanup in `evillimiter-v2` correct, observable, and efficient. The current tree contains good building blocks (raw-socket ARP, ipset, tc, MAC tracking, cleanup) but they are wired with contradictory assumptions and several core paths are broken. This design keeps the CLI and the Linux-only MITM model, but replaces the split sniffers/threads/useless state flags with a single capture bus, one host-state coordinator, a transactional policy layer, and an explicit test harness.

No network-control feature may report success unless its kernel command succeeded. No host change may silently leave stale firewall/ARP/monitor state behind.

## 2. What Is Broken Today (verified in code)

| # | Severity | Finding | Evidence |
|---|----------|---------|----------|
| 1 | P0 | Bandwidth monitor never counts packets: writable `memoryview` slice is used as dict key (`TypeError`/`ValueError`), caught by broad `except: pass`. Monitor, analyze, watch bandwidth, and spoof adaptive interval all receive zero. | `evillimiter/networking/monitor.py:250-266, 324-345` |
| 2 | P0 | Direction is ignored for blocking. `block()` adds every host to one ipset and installs only a `dst` match rule, so `--upload` blocks the wrong direction and default `BOTH` still leaks upload traffic. | `limit.py:204-236`, `rule_generator.py:78-84` |
| 3 | P0 | Shutdown restore is ordered wrong. `_surgical_network_cleanup` stops `arp_spoofer` (closing its raw socket), then `_free_host` calls `remove()` which tries to send restore ARP on the closed socket. | `main_menu.py:228-249`, `spoof.py:197-268, 340-348` |
| 4 | P0 | One host failure can kill all spoofing. `_failure_count` is global; 5 failures anywhere trigger `_emergency_stop()` and network cleanup. | `spoof.py:94, 406-416, 478-500` |
| 5 | P0 | IP-change anti-evasion does not update kernel state. `MACTrackingCallback.on_ip_change` mutates `host.ip`, but prebuilt ARP packets, ipset membership, tc marks, and monitor address maps still use the old IP. Injection callbacks are no-ops. | `tracker.py:344-400`, `spoof.py:143-176`, `limit.py:358-386` |
| 6 | P0 | Commands are fire-and-forget. `execute_batch()` ignores exit codes; `host.limited/blocked=True` is set even when tc/ipset/iptables failed. Partial direction removal also clears both flags and drops one shared state record. | `limit.py:146-310`, `shell_optimized.py:169-191` |
| 7 | P0 | `tc` burst calculation corrupts units (`"2mbit"` becomes `2kbit`) and `tc` root qdisc is created outside the limiter without ownership state; stealth `netem` path is never wired and lacks valid parent classes/qdiscs. | `limit.py:388-529`, `utils.py:66-93` |
| 8 | P1 | Scanner uses `socket.gethostbyname(socket.gethostname())` as ARP source IP and shells out via `os.popen("ip link ...")`. Wrong source IP on multi-homed/DHCP/container hosts; unnecessary shell. `attacker_ip` is already passed in. | `scan.py:738-783, 899-937` |
| 9 | P1 | IPv6 scan is broken and unsafe: zero ICMPv6 checksum, hardcoded `fe80::1`, wrong NA option offset, RS expects RA, and IPv6 entries crash the IPv4 sort key `ip.split(".")`. Downstream tools are IPv4-only. | `scan.py:201, 1512-1649`, `raw_socket_utils.py:130-283` |
| 10 | P1 | Fingerprinting clobbers itself: `_fingerprint_hosts` writes `host.name = "(Vendor Device)"`; passive DHCP/mDNS/UPnP/NetBIOS enrichment refuses to update non-empty names. Duplicate `_get_mac_vendor`/`_netbios_query` and dead `_resolve_host_info`/`_passive_scan`. | `scan.py:1112-1113, 1216, 1327, 1395-1494`, `537-639` |
| 11 | P1 | SSDP/UPnP enrichment performs outbound `urlopen(LOCATION)` on arbitrary packet input, follows redirects/proxies, unbounded threads/body, and runs even in stealth/no-fingerprint mode. SSRF/OPSEC leak. | `scan.py:588-643` |
| 12 | P1 | Four+ independent sniffers/loops exist: monitor raw socket, tracker raw socket, watcher DNS `scapy.sniff(timeout=0.25)` reopened continuously, scanner background `sniff()` every 0.25s. Watcher also runs a full-subnet active scan every 45s for blocked hosts. | `monitor.py`, `tracker.py`, `watch.py:230-289`, `scan.py:813-818` |
| 13 | P1 | Watcher reconnect callback calls `record_reconnection(new_host, old_ip, new_host.ip)` instead of the old/new host pair; `_reconnect_callback` handles replace semantics that no longer exist. | `watch.py:244-260`, `main_menu.py` reconnect handler |
| 14 | P1 | `ipset_manager.py` uses `shell=True` strings and `sudo` per call, pre-seeds five sets that no code uses, and `add_ips` is not an atomic restore. No rule ownership/comment or safe `--flush` of legacy artifacts. | `ipset_manager.py`, `evillimiter.py` `--flush` |
| 15 | P1 | Monitor counts any captured Ethernet frame (not only frames addressed to the attacker), ignores VLAN tags/IP options, counts L2 padding/trailer bytes, and has non-atomic reset-on-read `get()` used by multiple consumers. | `monitor.py:1-360` |
| 16 | P2 | Host equality/hash is MAC-only; one Host cannot carry multiple IPv4/IPv6 addresses cleanly. Policy flags are scattered booleans, ghost state/fingerprint fields are written but never used for re-apply. | `host.py:16-126` |
| 17 | P2 | `scan` frees every existing host and discards policies before replacing the list. Coverage is unbounded (`list(IPNetwork)` materializes `/8`), no cancellation, stats not reset, and `_active_scan_broadcast` sleeps fixed timeouts even after all replies arrive. | `main_menu.py:305-319`, `scan.py:200-360, 760-970` |
| 18 | P2 | `Limiter`/`batch_*`/`HostWatcher`/`kill` claims in repository docs do not match code (sequential REJECT fallback, dead batch helpers, unused notrack enable path, broken netem). | `limit.py:567-642`, `cleanup.py:547`, `P*_REPORT/SUMMARY.md` |

## 3. Goals

- One kernel capture path (one `AF_PACKET` socket, one dispatch thread) shared by scanner, passive discovery, monitor, MAC tracker, and DNS watcher.
- Correct directional blocking and limiting for IPv4 and IPv6, with atomic batch membership updates, verified command results, rollback, and stale-state cleanup.
- Host identity that survives IP changes, keeps multiple addresses per MAC, separates vendor/name/fingerprint with provenance, and reconciles ARP spoof + firewall + tc + monitor + watcher after every change.
- Passive-first continuous discovery plus explicit `balanced`, `stealth`, and `passive` scan profiles; bounded, cancellable probing; machine-readable output.
- Persistent policy model: per-direction policy, TTL, schedule window, quota-to-block, whitelist, groups, monopoly auto-apply, audit log, and undo.
- Safe UPnP/mDNS/DNS/NetBIOS enrichment; no arbitrary URL fetch, no placeholder names, no unbounded workers.
- A real test suite: pure parser tests, injected fake command runner tests, deterministic event-loop tests, and root-only `ip netns` integration tests.
- Safe shutdown: restore victim and gateway ARP mappings while the socket is open, remove only tool-owned kernel state, restore `ip_forward` and interface qdisc state; `--flush` cleans leftovers after a crash.

## 4. Non-goals / anti-goals

- No Windows/macOS support; Linux networking is the only target.
- No kernel module, eBPF, or dependency on a running daemon.
- No `nftables` backend in this overhaul. The backend interface isolates it for a future adapter; this pass uses `iptables`/`ip6tables` + `ipset` + `tc`. Reason: existing deployments and package deps are iptables/ipset-oriented; switching backends needs its own integration matrix.
- No promise of “IDS-invisible” or “undetectable” behavior. Stealth means lower packet rate, jitter, minimal active probes, and no active HTTP fetch; ARP-based MITM is inherently detectable on a switched LAN.
- No shell strings, no `shell=True`, no `sudo sh -c`, no `os.popen`, no per-packet process spawn.
- Do not auto-merge two different MAC addresses into one Host based only on DHCP fingerprint. Fingerprint can be a persisted policy matcher, not an identity merge key (collisions would block the wrong device).
- Do not delete arbitrary firewall/qdisc state on flush; only tool-owned rules, sets, and qdisc handle.

## 5. Constraints

- Linux, privileged runtime (`CAP_NET_RAW`, `CAP_NET_ADMIN`); preflight must fail with a clear message if binaries/capabilities are missing.
- Python standard library + existing runtime deps (`netaddr`, `netifaces`, `scapy`, `colorama`, `tqdm`, `terminaltables`). `pytest` is dev-only.
- No secrets in policy/audit files or logs; policy store is user-readable JSON, mode `0600` when persisted.
- Packet-bus callbacks must not block: no subprocess, no network I/O, no sleeps. Slow work is queued to the controller worker.
- All state mutations to hosts/policies/spoofer/limiter are serialized through the controller worker. UI commands submit and wait; bus callbacks only enqueue.
- Legacy CLI forms remain valid unless explicitly listed as changed in §11.

## 6. Approaches Considered

1. **Patch files in place.** Add locks and small fixes to `scan.py`, `limit.py`, `spoof.py`, `monitor.py`. Cheapest initially, but keeps four sniffers, two command paths, scattered policy booleans, and untestable blocking calls; most findings in §2 would remain structurally possible.
2. **Incremental strangler around shared foundations (chosen).** Introduce `PacketBus`, `CommandRunner`, `HostRegistry`, `HostController`, and transactional `Limiter`; migrate existing features into them task by task; keep CLI behavior compatible while adding explicit profiles/commands. More files and a short transition period, but each task has a testable boundary and final architecture has one owner per concern.
3. **Rewrite networking stack around asyncio + nftables.** Cleanest long-term, but requires a new dependency/policy backend, new host model, and a large untestable landing; delays correctness fixes and risks kernel-version differences. Rejected for this pass.

## 7. Target Architecture

```
AF_PACKET (one socket)
        │
   PacketBus thread ── timers (rate sampling, maintenance ticks)
        │  parsed PacketFrame (bounded, read-only views/values)
        ├── HostScanner (passive listeners + active probes)
        ├── DiscoveryEngine (ARP/DHCP/mDNS/SSDP/NDP → registry events)
        ├── BandwidthMonitor (ingress frames to local MAC → snapshots)
        ├── MACAddressTracker (ARP IP change → controller event)
        └── HostWatcher (DNS log, targeted probe scheduling)

HostRegistry (MAC-keyed Host objects, address index, events)
        │
HostController worker (single serialized state machine; one queue)
        ├── PolicyManager (effective policy: whitelist/manual/persisted/monopoly,
        │                   TTL/schedule/quota/undo/audit)
        ├── Limiter ── TcController (tc marks/classes/filters/netem)
        │          └── FirewallBackend (ipset atomic restore + iptables/ip6tables rules)
        ├── ARPSpoofer event-loop thread (raw frames, explicit restore, per-host backoff)
        ├── BandwidthMonitor
        ├── MACAddressTracker / HostWatcher
        └── PolicyStore (policy.json + audit.jsonl)

CleanupManager / NetworkJanitor ── single controller.shutdown() callback, qdisc ownership,
                                   ip_forward restore, `--flush` recovery
```

Thread model: PacketBus thread + HostController worker + ARPSpoofer event-loop thread. No per-consumer sniff threads, no executor pool for spoof sends, no unbounded per-packet HTTP threads.

## 8. Component Decisions

### 8.1 Command execution — `networking/command_runner.py`

- `CommandResult(returncode: int, stdout: str, stderr: str)` with `.ok`.
- `CommandError(RuntimeError)` carries `.result`.
- `CommandRunner.run(argv, *, root=True, input_text=None, timeout=10.0, check=False) -> CommandResult`: positional argv only, never a shell string. If `root` and `euid != 0`, prefix `sudo -n`; if `euid == 0`, no `sudo`. `input_text` is passed via stdin for `ipset restore`, `iptables-restore`, `tc -batch`.
- Timeout kills the child and returns code `124`/raises `CommandError` on checked calls.
- `dry_run=True` records argv/input and returns success; used for `--dry-run` if added later, not for real success state.
- Binary discovery/preflight returns a report of missing tools; callers abort with actionable error.

### 8.2 Packet parsing — `networking/packet_parser.py`

Pure functions over `bytes`/`memoryview`, no Scapy in hot paths:
- Ethernet II + one or more VLAN tags (802.1Q/QinQ), preserving `src_mac`, `dst_mac`, `ethertype`, `vlan_ids`, original wire length.
- IPv4 with IHL options (reject truncated/zero/bad IHL); IPv6 base header (and extension walk up to a bounded limit).
- ARP validation: htype=1, ptype=0x0800, hlen=6, plen=4, op=1/2; expose sender/target MAC/IP.
- UDP and bounded payload views.
- DHCP over UDP 67/68: BOOTP `chaddr` from bytes 28:34, options 12 (hostname), 53 (message type), 55 (parameter request list as tuple of ints), 57 (max message size), 60 (vendor class), 61 (client id). Never read Scapy layer leaks.
- DNS/mDNS over UDP 53/5353: parse all questions and answers, not just first; compression pointer loop guard (max 16 hops), bounds-checked name decode; return `(name, type, ttl, value)`.
- SSDP over UDP 1900: bounded HTTP header parse only; return method/status, `LOCATION`, `SERVER`, `USN`, `ST`/`NT`; no network I/O.
- Parser failures return `None`/empty result; never raise on malformed packet input.

### 8.3 Packet bus — `networking/packet_bus.py`

- `PacketBus(interface, *, local_mac=None, filter_bpf=True, socket_factory=None)`.
- One raw `AF_PACKET`/`SOCK_RAW` socket bound to interface; non-blocking receive into reusable buffer; one dispatcher thread with selector/recv timeout for timers.
- Kernel classic BPF filter for ARP/IPv4/IPv6 when supported; if attach fails, fall back to user-space classification. Other EtherTypes are dropped before user-space work.
- `subscribe(kind, callback) -> Subscription`; `kind` in `ARP, IPV4, IPV6, DHCP, DNS, MDNS, SSDP, NDP, ALL`. Application kinds are classified from UDP ports. `add_timer(interval, callback) -> Subscription`.
- Frame delivery: `PacketFrame(timestamp, interface, direction, wire_len, ethernet, arp|ipv4|ipv6, transport, app)` where `direction` is `TO_LOCAL` (`dst_mac == local_mac`), `FROM_LOCAL` (`src_mac == local_mac`), or `FOREIGN`. The bus captures only once; no consumer opens its own raw socket.
- Exceptions in a callback are caught, logged rate-limited, counted in `bus.stats`; one bad consumer must not kill capture. Callback budget is non-blocking.
- `stop(timeout=2.0)` unsubscribes all, closes socket, joins thread. Idempotent.

### 8.4 Host identity — `networking/host.py`, `networking/host_registry.py`

- `Host`: stable per MAC (normalized lowercase), holds `addresses` by family (`ipv4_addresses`, `ipv6_addresses`, primary `ip` for compatibility as property), `mac`, `vendor`, `name`, `name_source`, `fingerprint`, `randomized_mac`, `state`, `first_seen`, `last_seen`, and current `PolicySpec` per direction. Derived UI properties `blocked`, `limited`, `spoofed`, `watched`; no independent boolean writes from multiple modules.
- `HostFingerprint`: `dhcp_option_55` tuple, `dhcp_hash` (canonical lowercase hex sha256 of the raw option 55 bytes, only when option 55 is non-empty), `dhcp_max_message_size`, `dhcp_vendor_class`, `dhcp_client_id_hash`, `mdns_services` tuple, `upnp_model`, `netbios_name`; updates preserve provenance and do not require name to be empty if the new source has higher precedence.
- Name precedence: `dhcp > mdns > netbios > ssdp > dns`; `name_source` always recorded. Vendor never populates `name`.
- Random MAC flag: locally administered bit (`first octet & 0x02`) set; vendor OUI lookup skipped/marked for LAA.
- Address ownership: every address has a per-address `last_seen` timestamp. Registry `observe` keeps an ownership index `(family, ip_int) -> MAC`; the latest observation sequence wins a conflict, removing the address from the previous Host and emitting `ADDRESSES` for both (both Hosts stay). `sweep_states(now, active_timeout=120, ghost_timeout=600)` transitions ACTIVE → STALE (emit `UPDATED`) → GHOST (emit `GONE` once) based on `last_seen`; it never removes Hosts. `prune_addresses(now, ttl=900)` removes addresses not re-observed within TTL and emits `ADDRESSES`; it never runs kernel commands. Scan absence alone never marks GONE.
- `HostRegistry`: `observe(candidate) -> HostUpdate` (event kinds `NEW`, `UPDATED`, `ADDRESSES`, `GONE`), `get_by_mac`, `get_by_address`, `snapshot`, `sweep_states`, `prune_addresses`, `mark_gone(mac)`, `address_index_snapshot()` copy-on-write for the monitor keyed by `(family, int)` to avoid IPv4/IPv6 integer collisions. Registry emits events to controller; it never runs kernel commands itself.
- Multiple addresses per Host; removing one address updates only that address index. GONE means not observed past the ghost grace window, not instant removal; policy bindings stay in the policy layer, active kernel/monitor/spoofer state is cleared by the controller until the host is observed again.
- Fingerprint policy matching: persisted bindings are MAC-keyed; an optional stored `dhcp_hash` is only a secondary guard for that same MAC (mismatch leaves the binding stored but inactive, rate-limited audit `fingerprint_mismatch`). A fingerprint is never used to bind a policy to a different MAC. Whitelist fingerprint entries may match any Host with that `dhcp_hash` because they only exempt traffic; they still do not merge Hosts.

### 8.5 Scanning — `networking/scan.py`

`HostScanner(interface, gateway_ip, attacker_ip, local_mac, bus, runner, registry)`; `ScanOptions` / `ScanProfile {BALANCED, STEALTH, PASSIVE}` / `ScanResult(hosts, stats)` / `ScanStats`.

- Validate range first; do not materialize unbounded networks. Default hard cap `max_hosts=4096`; reject larger active sweeps with an error suggesting a narrower range/`--max-hosts`. Passive mode ignores candidate enumeration and only observes.
- Seed from local neighbor cache (`ip neigh show dev ...`, `ip -6 neigh ...`) via `CommandRunner`, no shell.
- ARP probe source uses `attacker_ip` and interface MAC; never hostname lookup or `os.popen`.
- Pending-set algorithm: send probe for each candidate with paced interval; retry only unanswered candidates after 500 ms, max 2 retries; finish immediately when answered + failed pending set is empty; no fixed full-timeout sleep after completion. Track `probed`, `retries`, `answered`, `passive`, `duration`, `cancelled`, `truncated`.
- Pacing constants: balanced 5 ms base with small jitter; stealth uniform 15–60 ms jitter, shuffled target order; passive no probes. Cancel event stops promptly and returns partial `ScanResult` with `cancelled=True`.
- Passive listeners subscribe *before* any active probe so fast DHCP/mDNS/SSDP/ARP replies are not lost. Background passive monitor is opt-in (enabled for balanced/stealth unless `--no-background`); disabled by `--no-fingerprint` in stealth.
- Profiles:
  - `BALANCED`: neighbor seed + ARP sweep/retry + passive listeners + active fingerprint probes (mDNS/SSDP/NetBIOS) subject to limits.
  - `STEALTH`: neighbor seed + shuffled low-rate ARP sweep/retry + passive listeners; no multicast probes, no active NetBIOS/SSDP fetch, safe DHCP/mDNS/SSDP passive parsing only.
  - `PASSIVE`: neighbor cache read + bus observation for a bounded window (default 5 s, configurable); sends nothing.
- Fingerprinting runs via bounded workers/tasks with timeouts; no `urlopen`; SSDP HTTP fetch allowed only in BALANCED with fingerprinting enabled, only `http://`, only when LOCATION host equals sender IP, max 64 KiB body, 1 s timeout, max 2 concurrent fetches, cache by location TTL 10 min, no proxy/redirects; extract friendlyName/modelName only.
- NetBIOS NBSTAT parser validates transaction/suffix and decodes labels correctly; one worker per probe bounded by a small pool.
- IPv6: `scan` seeds `ip -6 neigh`, observes NDP/RA/NA/mDNS AAAA via bus, and in BALANCED sends a bounded ICMPv6 Echo Request to `ff02::1` (and optional unicast retry to discovered link-local addresses) using interface link-local source and correct ICMPv6 checksum (`IPV6_CHECKSUM` set or manual pseudo-header). It attaches IPv6 addresses to existing hosts by MAC; never inserts IPv6 strings into IPv4 sort keys. Stealth disables multicast echo; passive only observes. `--no-ipv6` disables IPv6 discovery/application.
- Scanner does not free existing hosts. It upserts results into registry; policy state survives rescan. Scan stats reset each scan.
- `scan --json` emits schema-versioned JSON (hosts with addresses, mac, name/source, vendor, state, randomized flag, policies; scan stats) with no progress/banners on stdout. Errors on stderr and non-zero/OK error status in menu.
- Fingerprint placeholder `(Vendor Device)` removed; UI shows vendor and name as separate fields.

### 8.6 Passive discovery & enrichment

- `DiscoveryEngine` subscribes `ARP, DHCP, MDNS, SSDP, NDP` on `PacketBus`; maps sender MAC/IP/DHCP/mDNS/SSDP details into registry candidates. New devices are added while idle; emits `NEW`/`ADDRESSES` events so policy manager can auto-apply and UI can mark new hosts.
- DHCP fingerprint source is BOOTP `chaddr`; option 55 only from DHCP option bytes; updates existing host fingerprint.
- mDNS processes every answer (PTR/SRV/TXT/A/AAAA) with stable service names; no first-answer-only behavior.
- SSDP fetch constrained as in §8.5 and cached; never runs in stealth/passive.
- NetBIOS active query only in balanced+fingerprint; timeout 1 s; no duplicate method definitions.

### 8.7 Blocking and limiting

**Direction semantics:** `Direction` is an `IntFlag` (`OUTGOING=1`, `INCOMING=2`, `BOTH=3`). For forwarded traffic:
- OUTGOING (victim upload) matches source address of the victim.
- INCOMING (victim download) matches destination address of the victim.
Each direction has an independent policy state per host; uploading can be limited while download is blocked, etc.

**FirewallBackend** (`networking/firewall.py`):
- Tool-owned sets (versioned): `evillimiter_v2_block_out` and `evillimiter_v2_block_in` for IPv4; `evillimiter_v2_block6_out` and `evillimiter_v2_block6_in` for IPv6 (`family inet6`).
- Owned iptables/ip6tables rules in FORWARD carry `-m comment --comment evillimiter-v2` and match each set with `src` (out) or `dst` (in), rejecting with TCP reset for `-p tcp` and ICMP port unreachable/default reject for others (`ip6tables --reject-with icmp6-port-unreachable`). Rule specs are exact argv lists, checked idempotently (`-C`) before `-A`, deleted only when owned.
- Writes use `ipset restore -exist` through stdin in one subprocess for all membership changes (lines `add <set> <ip>` / `del <set> <ip>`); rule ensure/remove uses `CommandRunner` and checks return codes. If ipset is unavailable or fails preflight, fall back to tracked sequential per-host REJECT rules built from exact specs and deleted from the tracked list; never claim success on partial failure.
- Before a mutation, snapshot affected set membership/rule existence; on any non-zero result, best-effort rollback to snapshot and raise `PolicyApplyError`, leaving limiter state unchanged. All adds/removes are idempotent (`-exist`).
- Preflight checks `ipset`, `iptables`, `ip6tables`, versions, and reports missing tools before startup (does not silently disable direction support).
- `NetworkJanitor.flush(interface)`: remove owned v2 rules, destroy v2 sets, remove legacy `evillimiter_blocked` rule/set (matching the exact legacy rule), remove owned tc root handle `10:`, and remove a legacy tool-era root `1: htb default 30` (see §8.13); never flush whole tables or unrelated qdiscs.

**TcController** (`networking/traffic_control.py`):
- Own root qdisc `handle 10: htb default 30`. `ensure_root()` creates the root and the reserved default class `10:30 htb rate 100gbit ceil 100gbit` (idempotent via `tc -j class show`), so unclassified/attacker traffic passes unshaped; class ID 30 is excluded from the limit-ID pool. Preflight `tc -j qdisc show dev IFACE`: if root is absent/noqueue, create tool root; if tool root `10:` exists, reuse and ensure default class; if root is legacy `1: htb default 30`, report `RootState.LEGACY` and fail startup with a message to run `--flush`; any other root is `FOREIGN` and fails with a clear error. Track `owned_root` in cleanup state.
- Mark IDs allocated from a bounded pool (1..999, excluding 30), unique per host-direction-family; marks written as hex (`--set-mark 0x...`) and matched with `tc filter ... protocol ip|ipv6 ... handle <hex> fw flowid 10:<id>`.
- Limit direction: upload mark in mangle POSTROUTING `-s host_addr`; download mark in mangle PREROUTING `-d host_addr`; `ip6tables` equivalents for IPv6. Mark rules per host per address family.
- HTB class `10:<id> htb rate <rate> ceil <rate> burst <burst_bytes>`; burst computed from bits/sec (10 ms bucket, floor 1600 bytes), never by string stripping.
- `LimitProfile.SHAPE`: HTB rate class only. `LimitProfile.STEALTH`: also attach `netem` leaf under class `10:<id>` with delay/jitter/loss mapped from the validated rate (`<50kbps`: 200/100/20, `<500kbps`: 150/80/10, `<2000kbps`: 100/50/5, else 50/25/2) using a unique qdisc handle. Tests pin command order; netem only exposed via `limit --profile stealth`.
- `apply` executes commands via runner; if a mid-sequence command fails, it stops and runs the reverse cleanup sequence for commands already applied, then raises. `remove` deletes filter, netem (if any), class, mark rules in that order; deletes only tracked IDs.
- `Limiter` keeps per host `HostKernelState` with per-direction `AppliedPolicy` (kind, rate/profile, ids, addresses, family) and supports `apply(host, direction, spec)`, `clear(host, direction)`, `refresh_addresses(host, old, new)`, `apply_many(hosts, spec)` (batches ipset membership; tc loop still verified per host), and `cleanup()`. `HostKernelState` is updated only after all backend steps succeed.
- Firewall membership is derived from the aggregate of all active `HostKernelState`s with a refcount per `(set_name, address)`. Clearing one host removes an address from a set only when no other active host policy still references it; a shared/reassigned IP cannot be unblocked by clearing the previous owner. Membership diffs are sent as one `ipset restore` batch.
- IP change sequence (controller-driven): update spoofer for new address → add new firewall/mark rules → remove old rules → restore old IP mapping if needed → update monitor address map. Old rules never orphan.
- Blocking adds member addresses to the correct set(s); limiting removes block membership for that direction and applies tc; switching policy is clear-then-apply or diff apply with rollback. Freeing one direction never clears the other direction.
- IPv6 firewall/tc rules are applied to all observed unicast IPv6 addresses of the host (link-local, ULA, global), excluding multicast/unspecified/loopback and protected addresses. Functional IPv6 interception requires the NDP/RA spoofing in §8.8; if no gateway link-local or interface link-local is available, IPv6 rules still apply to traffic that already transits the attacker, and status/preflight reports `ipv6_mitm=unavailable` rather than claiming interception.

### 8.8 ARP/NDP spoofer — `networking/spoof.py`

- Event-loop thread owns raw packet socket, host packet cache, and all spoof tasks. Public `add`, `remove`, `update_host`, `set_gateway_ipv6`, `start`, `stop` submit commands to that loop; no default executor, no blind CPU pinning. The spoofer starts with the controller and stays running idle when no host needs MITM; it stops only on controller shutdown or unrecoverable interface failure (no stop/reopen churn when the last host is freed).
- IPv4: each known host has two poisoned mappings (host sees gateway at attacker MAC; gateway sees host IP at attacker MAC). Cache rebuilds on IP/MAC change. Sending is direct `send`/`sendto` in the loop; no per-packet executor hop.
- IPv6 interception is in scope via NDP/RA spoofing, not ARP. Requires the interface link-local address and the gateway link-local address (learned from RA/`ip -6 route show default dev IFACE`; if either is missing, IPv6 MITM is marked unavailable and no IPv6 poison frames are sent). While any IPv6 host is spoofed:
  - send unsolicited Neighbor Advertisements to the victim mapping the gateway link-local (and gateway on-link address if known) to the attacker MAC;
  - send unsolicited Neighbor Advertisements to the gateway mapping each victim unicast IPv6 address to the attacker MAC;
  - send Router Advertisements from the attacker's interface link-local advertising the attacker as default router (router lifetime 1800 s, source link-layer option = attacker MAC), refreshed periodically;
  - enable per-interface IPv6 forwarding (`net.ipv6.conf.<iface>.forwarding=1`) and snapshot its original value in the runtime ownership marker (§8.13). The attacker must already have a working IPv6 default route; forwarding is restored on stop.
- Periodic refresh with jitter; interval bounded [0.5, 5.0] s; optional boost for recently changed/active hosts using monitor snapshot (caller passes rate only, no blocking `get()` side effect). One host's send failure increments only that host's failure count and backs off exponentially up to 30 s; socket-level errors (ENETDOWN/ENODEV/EBADF) counted separately; 5 consecutive interface errors invoke `on_interface_failure` once, never silently kill all host tasks on unrelated errors.
- `remove(host, restore=True)` sends restore mappings then stops that host's task. `stop()` first restores all hosts *while the raw socket is still open*: IPv4 dual restore (victim ARP entry for gateway, gateway ARP entry for victim, each repeated, Ethernet source stays attacker MAC so switch CAM table is not poisoned), IPv6 corrective NAs (gateway link-local → real gateway MAC to victim; victim addresses → real victim MAC to gateway) plus RA with router lifetime 0 from the attacker link-local (never impersonates the gateway), then cancels tasks and closes socket. `shutdown` order guarantees this runs before limiter cleanup and before bus stop.
- `update_host(host, old_ip)` restores old gateway mapping if needed, rebuilds cache for new IP/IPv6 addresses, and continues the same host task without dropping block coverage.
- IPv6 policy addresses are all observed unicast IPv6 addresses of the host; privacy/temporary address churn is handled by registry address pruning (§8.4) and controller address refresh, not by merging MACs.

### 8.9 Bandwidth monitor — `networking/monitor.py`

- Consumes `PacketBus` frames; no own socket/thread. Uses `local_mac` and counts only `TO_LOCAL` frames (avoids double-counting forwarded copies); VLAN/IP options handled by parser; byte count uses IP total length (excludes Ethernet padding); packets map by source IP = upload, destination IP = download. IPv6 addresses included via registry address map.
- Copy-on-write `(family, ip_int) → host` map updated only via controller; hot path does lock-free snapshot read. Rate sampler runs as a bus timer (no reset-on-read). State per host updated on bus thread; timers publish immutable `BandwidthSnapshot` atomically.
- API: `add(host)`, `remove(host)`, `replace_addresses(host, old, new)`, `snapshot(host) -> Optional[BandwidthSnapshot]`, `totals(host)`. `get(host)` kept as non-destructive alias returning a copy. Snapshot fields: `upload_rate`, `download_rate` (`BitRate`), `upload_total`, `download_total` (`ByteValue`), `upload_packets`, `download_packets`. `monitor`, `analyze`, watch, and spoofer read snapshots; nothing resets counters on read.
- Host self-traffic and gateway/attacker excluded from host maps.

### 8.10 MAC tracker & watcher

- `MACAddressTracker(bus)` has no own socket/thread; subscribes ARP; validates protocol/opcode/lengths; calls each host callback once per IP change (debounce duplicate announcements, min 250 ms). Callback contract is enqueue-only (controller worker does kernel updates); exceptions isolated.
- `HostWatcher(bus, registry, scanner, log_limit=100)`:
  - no full-subnet rescan loop; reconnect events come from registry/discovery (`ARP/DHCP/mDNS/NDP`);
  - watched, STALE, and GHOST hosts schedule targeted unicast probes via scanner with backoff 5→10→30 s on the bus timer;
  - DNS observation uses Bus DNS parser (no Scapy sniff loops); log is a bounded ring; `record_reconnection(host, old_ip, new_ip)` takes the correct host and updates watch context;
  - domain classifier remains a small local function; no hidden thread restart every 0.25 s.

### 8.11 Controller & policy engine

**HostController** (`networking/controller.py`):
- Owns the single serialized worker queue/thread; public methods (`register_host`, `unregister_host`, `apply_effective`, `free`, `handle_addresses_changed`, `call`, `enqueue`, `shutdown`) submit and wait (CLI) or enqueue (bus events); policy provider protocol `handle_discovery(host)`, `handle_lost(host)`, `tick(now)`. Worker also drives PolicyManager `tick(now)` every 0.5 s.
- Reconciles all dependent components for a host: spoofer membership, limiter policy/addresses, monitor map, tracker subscription, watcher subscription. Spoofer starts once at controller start and stays running idle when no host needs MITM; it stops only on controller shutdown or unrecoverable interface failure.
- On new host: registry event → policy manager computes effective policy → applies if allowed. On IP/MAC/address change: anti-evasion sequence in §8.7. On GONE: controller removes active limiter/tc/firewall/monitor/tracker/spoofer state for that host while the policy manager keeps manual/persisted/monopoly bindings; the host returns ACTIVE and re-applies policy when observed again. Worker tick calls `registry.sweep_states(now)` and `registry.prune_addresses(now)` before `provider.tick(now)`.
- `shutdown()` idempotent sequence: stop policy ticks/watcher/tracker subscriptions → spoofer restore+stop (socket open) → clear all policies/limiter cleanup (rules, sets, tc) → monitor detach → bus stop. CleanupManager registers only this orchestration callback plus qdisc/forwarding state restoration from the runtime ownership marker; no duplicate component callbacks.

**Policy model** (`networking/policy_model.py`, `networking/policy_store.py`, `networking/policy.py`):
- `PolicyKind {NONE, BLOCK, LIMIT}`; `LimitProfile {SHAPE, STEALTH}`; `PolicySpec(kind, rate: Optional[BitRate], profile, expires_at: Optional[float], quota_bytes: Optional[int], schedule: Optional[ScheduleWindow])`.
- `Duration` grammar: `^[1-9][0-9]*(s|m|h|d)$` (seconds/minutes/hours/days); invalid/zero rejected.
- `ByteSize` grammar for quota: decimal units `B`, `KB`, `MB`, `GB` (`1 KB = 1000 B`); must be > 0.
- `ScheduleWindow`: day set (`mon..sun`, ranges `mon-fri`) + local `HH:MM-HH:MM` with end > start; `--schedule "mon-fri 09:00-17:00"`. Inactive window means policy not applied (binding kept); no cross-midnight windows in this pass (reject with clear error).
- Whitelist entries match normalized MAC or IP, or a `fingerprint` entry holding the canonical `dhcp_hash` (protective only: exempts any host with that fingerprint, never merges identities). Gateway and attacker addresses are implicitly protected and cannot be targeted by block/limit/monopoly/auto bindings.
- Persisted store path: `$XDG_STATE_HOME/evillimiter/policy.json` (default `~/.local/state/evillimiter/policy.json`), schema version 1, atomic write (`tmp` + `fsync` + `os.replace`), mode 0600, parent mkdir 0700. Corrupt JSON is moved to `policy.json.corrupt-<ts>` and an empty store is used with warning. Stores: persisted bindings (`mac`, optional canonical `dhcp_hash` guard, direction, policy, schedule), groups (name → MAC set), whitelist, audit cursor; no secrets. A stored binding applies only to its own MAC; if its optional `dhcp_hash` is set and the host's current `dhcp_hash` differs, the binding stays stored but inactive with rate-limited audit `fingerprint_mismatch`.
- Audit: `audit.jsonl` append-only lines `{ts, action, target, direction, policy, result, detail}`; `audit [--limit N]` reads last N. Undo history is in-memory last 20 policy mutations (host policy before/after snapshots + persisted flag); `undo` restores state and store entries and logs an `undo` event. Group/whitelist/admin store edits are not undo targets.
- Precedence per host/direction (highest first): whitelist/implicit protection → quota-block override → direct manual/persisted binding → active monopoly auto-block → none. Manual session policy overrides persisted/auto for the session; `--persist` writes the same binding to disk. `free` removes manual + persisted binding for the target direction and clears quota state; `free` without direction clears both.
- Effective state evaluation on discover/change/tick:
  - expired bindings removed (manual expiry and persisted expiry), audit `expired`;
  - schedule inactive → policy NONE while binding remains; active → binding policy;
  - quota: when a LIMIT policy has `quota_bytes`, baseline is monitor totals at activation; when cumulative bytes across its active direction(s) exceed quota, that policy's directions switch to BLOCK (override) and audit `quota_exceeded`; cleared by `free` or new policy;
  - groups are target macros expanded at command time (group definitions persist; `block @group` applies/persists per member; new members are not retroactively blocked unless a new command or explicit auto rule);
  - `monopoly on [--exclude ids]` is a session auto-block rule for all current/future non-whitelisted non-excluded hosts; `off` clears only monopoly-applied policies (manual/persisted remain).
- PolicyManager exposes deterministic methods for tests: `evaluate(host, now)`, `tick(now)`, `apply_command(targets, direction, spec, persist)`, `clear_command(targets, direction)`, `set_monopoly`, `undo`, `handle_discovery(host)`, `handle_lost(host)`.

### 8.12 CLI / menu changes — `menus/main_menu.py`, `menus/parser.py`

Commands after change (existing forms preserved):
- `scan [--range CIDR|START-END] [--profile balanced|stealth|passive] [--stealth] [--passive] [--no-fingerprint] [--no-ipv6] [--duration SEC] [--max-hosts N] [--no-background] [--json] [--no-progress]`
  - `--stealth` = `--profile stealth`, `--passive` = `--profile passive`; conflicting profile flags error.
  - scan merges into registry; does not free existing hosts/policies. Progress only on TTY and not with `--json`.
- `hosts [--force] [--json]`: show ID, IPv4/IPv6 addresses, MAC, name (source), vendor, randomized marker, state, per-direction policy.
- `limit ID|@GROUP RATE [--upload|--download] [--duration DUR] [--persist] [--profile shape|stealth] [--quota SIZE] [--schedule SPEC]`
- `block ID|@GROUP [--upload|--download] [--duration DUR] [--persist] [--schedule SPEC]`
- `free ID|@GROUP [--upload|--download]`
- `whitelist add|remove MAC|IP` (persisted), `whitelist list`
- `group create|delete|add|remove|list NAME [IDs...]` (persisted)
- `monopoly on [--exclude IDs] | monopoly off`
- `undo`, `audit [--limit N]`
- Existing `add`, `monitor`, `analyze`, `watch`, `clear`, `help`, `quit`, `exit` remain; handlers delegate to controller/policy manager and monitor snapshots.
- ID parser accepts numeric ID, IP, MAC, or `@group`; invalid/whitelisted/gateway targets produce clear errors. `add` rejects locally-invalid addresses; manually added hosts get `name_source="manual"` if named.
- `--flush` in `evillimiter.py` runs `NetworkJanitor.flush(interface)` and reports removed rules/sets/qdisc; never touches unrelated tables/qdiscs. Startup runs recovery/preflight first.
- `monitor --interval` validates positive float; analyze duration validates positive int.

### 8.13 Cleanup — `networking/cleanup.py`, `networking/janitor.py`, `networking/state_marker.py`

- `RuntimeStateStore` persists tool ownership in `/run/evillimiter/state.json` (0900 dir, 0600 file; override for tests/`state_dir`): schema version, pid, interface, original `net.ipv4.ip_forward`, original `net.ipv6.conf.<iface>.forwarding`, owned tc root handle, and marker written atomically before any kernel mutation. Clean shutdown restores exact forwarding values, removes owned state, then deletes the marker. After a crash the marker survives.
- `CleanupManager` keeps the runtime marker handle; signal handler is reentrancy-guarded and calls one controller shutdown callback, then deletes the qdisc only if owned, then restores IPv4 and per-interface IPv6 forwarding from the marker, then clears the marker. Atexit fallback runs the same once-guarded sequence. Remove component-level duplicate stop callbacks; `_remove_tool_rules` delegates to limiter/janitor owned cleanup.
- `NetworkJanitor` methods: `probe_interface(interface)`, `recover(interface, state_file=None)`, `flush(interface, state_file=None)`, `owned_root_present(interface)`. Uses `CommandRunner`, no shell.
- Startup `recover`: if a marker exists for another interface, refuse with a clear message naming the recorded interface and touch nothing. If a marker exists for this interface and its pid is not alive, restore the recorded forwarding values, remove owned v2 rules/sets, remove tc root only when `probe_root()==OWNED`, remove marker, report. If no marker, never modify forwarding values (only warn about leftover owned rules/sets unless `--flush`). If a marker pid is still alive, refuse to clean another running session.
- Explicit `--flush`: runs `recover` plus legacy cleanup: legacy `evillimiter_blocked` rule/set, legacy tc root `1:` only when `tc -j` identifies `htb` root handle `1:` with default `30` (tool-era signature), leaving any other root untouched with a warning. No marker + no legacy match => leave forwarding untouched. Never flush whole tables or unrelated qdiscs.
- Startup preflight treats root `1: htb default 30` as `LEGACY` and fails with "run evillimiter --flush", never auto-deletes on normal startup; any foreign root fails without changes.

## 9. Defaults Set by This Design (builder should not reopen)

- Balanced pacing 5 ms ± jitter; stealth 15–60 ms uniform jitter; passive window 5 s; retry 500 ms max 2; max 4096 active candidates.
- Scan profiles are explicit; `--stealth`/`--passive` aliases. Stealth implies no active fetch/multicast probes; `--no-fingerprint` skips active fingerprint; passive sends nothing.
- Host state: ACTIVE within 120 s of `last_seen`, STALE until 600 s, then GHOST (`GONE`); address TTL 900 s (per-address `last_seen`); scan absence never triggers GONE; defaults configurable in registry/controller constructors.
- Policy store opt-in for block/limit via `--persist`; whitelist and group definitions always persisted; monopoly is session-scoped. Manual policies persist across IP reconnect while process lives. Persisted bindings are MAC-keyed; optional DHCP option-55 hash guard only for same MAC; fingerprint whitelist is protective and never merges MACs.
- New tc root handle `10:` with default class `10:30 htb rate 100gbit ceil 100gbit`; limit classes `10:<id>`, ID pool 1..999 excluding 30, marks serialized hex; netem leaf only with `--profile stealth`. Legacy tool root `1: htb default 30` blocks startup with a `--flush` instruction and is removed only by explicit `--flush`.
- Firewall sets/rules/version marker `evillimiter-v2`; legacy `evillimiter_blocked` cleaned on explicit `--flush`; shared address set membership is refcounted across active host states.
- IPv6 support is included for discovery, NDP/RA interception, blocking, and limiting; `--no-ipv6` (runtime `include_ipv6=False`) is the opt-out. Gateway link-local comes from RA or `ip -6 route show default dev IFACE`; missing link-local marks `ipv6_mitm=unavailable` while v6 rules still apply to transiting traffic. Host without observable IPv6 is still blocked/limited for IPv4; IPv6 addresses are added/removed via registry address events and pruning.
- Runtime ownership marker `/run/evillimiter/state.json` (pid, interface, original IPv4/interface-IPv6 forwarding, owned tc handle) written before kernel mutation; crash recovery restores forwarding from marker; absent marker means forwarding untouched.
- Spoofer is started at controller start and idles with zero tasks until shutdown; no full-subnet rescan loop in watcher.

## 10. Verification Strategy

- **Unit (no root):**
  - `tests/unit/test_command_runner.py`: argv only, root prefix/euid, stdin, timeout, check, dry-run.
  - `tests/unit/test_packet_parser.py`: golden frames for Ethernet/VLAN/QinQ, IPv4 options/truncation, IPv6, ARP validation, DHCP options, DNS compression/multi-answer/loop guard, mDNS SRV/PTR/TXT, SSDP headers, ICMPv6 checksum.
  - `tests/unit/test_packet_bus.py`: single socket, subscription kinds, timer delivery, callback exception isolation, stop idempotence, filter fallback.
  - `tests/unit/test_host_model.py`, `test_host_registry.py`: normalization, multi-address, randomized flag, name precedence, event kinds, address conflict latest-wins, address pruning, ACTIVE/STALE/GHOST sweep thresholds.
  - `tests/unit/test_firewall_backend.py`: exact ipset restore payload, direction src/dst, IPv6 family, idempotent rule ensure/delete, failure rollback, legacy cleanup, no shell.
  - `tests/unit/test_tc_controller.py`: root probe (ABSENT/OWNED/LEGACY/FOREIGN), default class 30 creation and pass-through, mark hex, class/filter/order, burst math (`2mbit`), netem profile, rollback, ownership-safe delete, legacy `1:` only on flush.
  - `tests/unit/test_limiter.py`: per-direction state, switch/clear one direction, failures leave state unchanged, address refresh, batch block uses one ipset restore, shared-IP refcounting across hosts.
  - `tests/unit/test_spoofer.py`: fake sender/clock; dual IPv4 restore while socket open, IPv6 NA/RA poison and corrective restore/RA lifetime 0, per-interface IPv6 forwarding snapshot, per-host failure isolation, backoff, update_host cache rebuild, idle with zero hosts, stop sequence.
  - `tests/unit/test_monitor.py`: ingress-only counting, VLAN/IP options, upload/download mapping, snapshot non-destructive, rate window.
  - `tests/unit/test_tracker_watcher.py`: ARP validation/debounce, callback enqueue-only, DNS ring cap, targeted probe backoff, reconnect record.
  - `tests/unit/test_scanner.py`: source IP, pacing, pending-set completion, cancellation, cap/refuse huge range, profiles, passive-before-probe, IPv6 no IPv4-sort crash, JSON schema.
  - `tests/unit/test_policy.py`, `test_policy_store.py`, `test_controller.py`: precedence, duration/schedule/quota expiry, groups/whitelist/monopoly, fingerprint same-MAC guard and whitelist semantics, persistence/atomic/corrupt file, undo/audit, serialized IP-change sequence, GONE clearing active state while binding survives, spoofer idle, shutdown order, discovery auto-apply.
  - `tests/unit/test_menu_commands.py`: parser compatibility, direction flags, target parsing, validation errors, scan not freeing policies, JSON flag.
  - `tests/unit/test_janitor.py`: runtime marker restore of IPv4/IPv6 forwarding, stale-pid recovery, absent-marker leaves forwarding, live-pid refusal, legacy `1:` removal only on flush.
- **Integration (root, Linux, `pytest -m integration`):**
  - `tests/integration/netns_harness.py`: creates isolated netns/veth pairs, configures addresses/gateway, always tears down in finally.
  - cases: ARP scan discovers victim; directional block stops upload-only vs download-only vs both (verify with traffic generator); tc limits both directions, default class passes baseline traffic, burst is valid; monitor counts bytes once on ingress; IP change re-applies block to new IP; ARP/NDP restore makes victim/gateway reachable after shutdown; cleanup leaves no owned rules/sets/root qdisc and restores IPv4/IPv6 forwarding; crash marker + `--flush` recovers leftovers; IPv6 NDP interception + directional block; foreign/legacy qdisc handling.
- **Verification commands:** `pytest -q`; `pytest -q -m integration` (only in root netns-capable environment); compileall/import smoke.
- **Performance acceptance (fake runner):** blocking 100 hosts with ipset performs one membership batch subprocess, not 100 sequential per-host iptables calls; stopping bus/monitor does not leave capture threads; parser passes golden frames without Scapy import in hot path.

## 11. Risks and Migration Notes

- Behavioral changes users must see in CLI help/README: scan merges (no longer frees policies), directional block actually filters, `free` can target a direction, `--persist`/policy commands, monopoly session scope, `--flush` removes only owned state, IPv6 applied by default when observed.
- Default policy flags: old `host.blocked/limited` readers must move to derived properties; ensure UI status and monitor/analyze do not depend on stale booleans.
- Root/netns integration is environment-sensitive; mark/skip cleanly and document prerequisites (`ip`, `tc`, `ipset`, `iptables`, `ip6tables`, `ip netns`).
- The repository has tracked backup `evillimiter/networking/old/` and stale report markdown; leave untouched in implementation unless a dedicated cleanup task is approved, but do not import from `old/`. Duplicate methods/dead paths in active `scan.py` are removed.
- Rollback: each phase is independently committable; if a task fails tests, revert that task only; no kernel-state-changing tests run without netns/root opt-in.

## 12. Left to the Builder

- Internal class/helper names not fixed above may follow existing style; the public interfaces, constants, command payloads, and defaults in §8–§9 are fixed.
- Exact splitting of unit test files may change if coverage of every listed behavior remains; no new runtime dependencies without approval.
- UI table formatting details/colors are free; required columns/semantics in §8.12 are fixed.

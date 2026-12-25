# Scanning & Blocking Overhaul Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make evillimiter-v2 scanning, discovery, blocking, limiting, anti-evasion, and cleanup correct, observable, atomic, and tested without changing its Linux MITM model.

**Architecture:** One `PacketBus` feeds discovery, monitor, tracker, watcher, and scanner. A single `HostController` worker serializes all host/policy/kernel/spoofer mutations. A transactional `Limiter` combines directional `iptables`/`ip6tables` + `ipset` sets with an ownership-aware `tc` controller. Policy state is computed by `PolicyManager` from whitelist/manual/persisted/monopoly bindings with TTL, schedule, and quota overrides.

**Tech Stack:** Python 3, Linux `AF_PACKET`, `iptables`/`ip6tables`, `ipset`, `tc`, existing runtime deps (`netaddr`, `netifaces`, `colorama`, `tqdm`, `terminaltables`); pytest for tests (dev-only), `ip netns` for root integration tests.

**Spec:** `docs/superpowers/specs/2026-12-25-scanning-blocking-overhaul-design.md`

## Global Constraints

- Linux only; privileged runtime (`CAP_NET_RAW`, `CAP_NET_ADMIN`). Preflight must fail with a clear message if required binaries/capabilities are missing.
- No secret material in policy/audit files or logs. Persisted files are mode `0600`, parent dir `0700`.
- No `shell=True`, no `sudo sh -c`, no `os.popen`, no shell command strings. Commands are argv lists or stdin for `*restore`/`*restore -batch` tools only.
- Packet-bus callbacks must not block: no subprocess, network I/O, or sleeps. Kernel changes run on the `HostController` worker thread.
- All host/policy/spoofer/limiter mutations serialize through the `HostController` worker. UI commands submit and wait; bus events enqueue.
- Never mark a host policy applied unless every kernel command succeeded. Failed mutation rolls back and raises.
- Never delete or flush unrelated firewall rules, ipsets, or qdiscs. Owned artifacts carry the `evillimiter-v2` marker, set names, or tc root handle `10:`.
- Keep existing CLI forms working. New behavior is additive unless listed in the spec §8.12/§11.
- Tests run without root by default. Root/network-namespace tests are marked `integration` and skip cleanly when prerequisites are absent.

## Review Focus

1. **Malformed/encapsulated packets** (VLAN/QinQ, IPv4 options, truncated/IPv6 fragments, DNS compression loops, DHCP option overflow): must be dropped safely without exceptions, miscounting, or memory growth.
2. **Partial kernel failure** (iptables/ipset/tc error mid-sequence, missing ipset, timeout): host state must remain unchanged, rollback must restore exact previous membership/rules, and error must surface to CLI.
3. **Address changes and duplicate announcements** (ARP/DHCP/mDNS/NDP, same IP repeated, IP move): all components (spoofer packets, firewall sets, tc marks, monitor index, tracker) must update exactly once with no stale old-IP rule.
4. **Dangerous/special targets** (gateway, attacker, whitelisted host, IPv6-only host, zero/broadcast/multicast, scan range > max_hosts, IPv6 address in IPv4 sort): must never crash, block self/gateway, or produce invalid rules.
5. **Shutdown/crash/`--flush`** (SIGINT/SIGTERM, repeated cleanup, socket closed before restore, foreign qdisc present): guest connectivity must be restored, owned state removed exactly once, foreign qdisc untouched.

---

### Task 1: Test harness, errors, CommandRunner

**Files:**
- Create: `pytest.ini`, `requirements-dev.txt`, `evillimiter/networking/errors.py`, `evillimiter/networking/command_runner.py`, `tests/conftest.py`, `tests/fakes.py`, `tests/unit/test_command_runner.py`

**Interfaces:**
- Consumes: none
- Produces:
  - `CommandResult(returncode: int, stdout: str, stderr: str)` with `.ok: bool`
  - `CommandError(RuntimeError)` with `.result: CommandResult`
  - `PolicyApplyError(RuntimeError)`, `ScanError(RuntimeError)`, `SpooferError(RuntimeError)`, `PreflightError(RuntimeError)`
  - `CommandRunner(dry_run=False, euid_getter=os.geteuid).run(argv: Sequence[str], *, root: bool = True, input_text: Optional[str] = None, timeout: float = 10.0, check: bool = False) -> CommandResult`
  - `RecordedCall(argv: tuple[str, ...], root: bool, input_text: Optional[str])`
  - `FakeCommandRunner`: `.calls`, `.queue(*results)`, `.fail_on(predicate: Callable[[RecordedCall], bool], result: CommandResult)`, same `run(...)`

- [ ] **Step 1: Write failing tests** in `tests/unit/test_command_runner.py`:
  - `test_argv_never_uses_shell`: feed `argv=["echo", "a b"]`; assert subprocess receives list and no shell string.
  - `test_root_prefix_only_when_not_root`: euid getter 1000 -> argv starts `["sudo", "-n", ...]`; euid 0 -> unchanged.
  - `test_input_text_passed_to_stdin`: `input_text="add s 1.2.3.4 -exist\n"` is in captured stdin.
  - `test_timeout_returns_124`: sleep command with `timeout=0.05` returns `returncode=124`.
  - `test_check_raises_command_error_with_result`: nonzero + `check=True` raises `CommandError` carrying result.
  - `test_dry_run_records_without_spawn`.
- [ ] **Step 2: Run `pytest tests/unit/test_command_runner.py -q`; expected FAIL (modules missing).**
- [ ] **Step 3: Implement** `errors.py`, `command_runner.py` using `subprocess.Popen`/`communicate` (no shell), `shlex` not used, `sudo -n` only when needed; add `pytest.ini` (`testpaths = tests`, marker `integration`), `requirements-dev.txt` (`pytest>=7`), `tests/fakes.py` with the fake above.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add command runner and test harness"`.

---

### Task 2: Policy primitives and input parsers

**Files:**
- Create: `evillimiter/networking/policy_model.py`, `tests/unit/test_policy_model.py`

**Interfaces:**
- Consumes: `BitRate`, `ByteValue` from `networking/utils.py`
- Produces:
  - `Direction(IntFlag)`: `NONE=0`, `OUTGOING=1`, `INCOMING=2`, `BOTH=3`; `pretty_direction()`
  - `PolicyKind(Enum)`: `NONE`, `BLOCK`, `LIMIT`; `LimitProfile(Enum)`: `SHAPE`, `STEALTH`
  - `HostAddress(family: int, address: str)` validating family in `{4,6}` and canonical IP text
  - `ScheduleWindow(days: frozenset[int], start_minute: int, end_minute: int)` with `active_at(now: float) -> bool` (local time, `tm_wday` 0=Mon; end > start)
  - `PolicySpec(kind, rate: Optional[BitRate]=None, profile=SHAPE, expires_at: Optional[float]=None, quota_bytes: Optional[int]=None, schedule: Optional[ScheduleWindow]=None)`; `PolicySpec.none()`; validation: LIMIT requires positive rate, BLOCK rejects rate/quota, quota only LIMIT and > 0
  - `parse_duration(text: str, *, now: float) -> float` (`^[1-9][0-9]*(s|m|h|d)$`, returns `now + seconds`)
  - `parse_quota(text: str) -> int` (`B|KB|MB|GB`, decimal 1000, `>0`, accepts floats like `1.5GB` -> `1_500_000_000`)
  - `parse_schedule(text: str) -> ScheduleWindow` (`"mon-fri 09:00-17:00"`, comma day lists allowed, rejects wrap/reversed/equal times)

- [ ] **Step 1: Write failing tests** in `tests/unit/test_policy_model.py`: duration (`30m` -> 1800s, reject `0s`/`30x`), quota (`1.5GB` -> 1500000000, reject `0B`), schedule active at Monday 10:00 (`TZ=UTC`), inactive 18:00, rejects `fri-mon`, `17:00-09:00`, invalid weekday; `PolicySpec` validation cases.
- [ ] **Step 2: Run `pytest tests/unit/test_policy_model.py -q`; expected FAIL.**
- [ ] **Step 3: Implement** `policy_model.py`; keep helpers pure and side-effect free.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add policy primitives and parsers"`.

---

### Task 3: Packet parser core

**Files:**
- Create: `evillimiter/networking/packet_parser.py`, `tests/unit/test_packet_parser.py`

**Interfaces:**
- Produces:
  - `EthernetFrame(src_mac, dst_mac, ethertype, vlan_ids: tuple[int,...], payload: bytes, wire_len: int)`
  - `ArpMessage(op, sender_mac, sender_ip, target_mac, target_ip)`
  - `IPv4Packet(src_ip, dst_ip, protocol, ttl, total_length, header_length, payload, src_ip_int, dst_ip_int)`
  - `IPv6Packet(src_ip, dst_ip, next_header, payload_length, payload, src_ip_int, dst_ip_int)`
  - `UDPDatagram(src_port, dst_port, payload)`
  - `parse_ethernet(data) -> Optional[EthernetFrame]` (Ethernet II + 802.1Q/QinQ)
  - `parse_arp(payload) -> Optional[ArpMessage]` (htype 1, ptype 0x0800, hlen 6, plen 4, op 1/2)
  - `parse_ipv4(payload) -> Optional[IPv4Packet]` (IHL >= 5, bounded total length, reject fragments? expose `fragment_offset` field; monitor may count bytes, parsers skip non-first fragments)
  - `parse_ipv6(payload) -> Optional[IPv6Packet]` (bounded extension walk; stop on Fragment header and mark `is_fragment`)
  - `parse_udp(payload) -> Optional[UDPDatagram]`
  - `mac_int(mac: str) -> int`, `ip_int(ip: str) -> int` helpers for index keys

- [ ] **Step 1: Write failing tests** with golden bytes: plain Ethernet + ARP; 802.1Q VLAN IPv4 UDP; QinQ double tag; IPv4 with IHL=6 options; truncated IPv4/IHL<5/zero length; ARP wrong hlen/op; IPv6 truncated; UDP length > payload. Assert exact parsed values and `None` for rejects.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** pure bounded parsing; no Scapy imports in module; catch/return None rather than leak exceptions.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add bounded packet parsers"`.

---

### Task 4: Application parsers and ICMPv6/NDP utilities

**Files:**
- Modify: `evillimiter/networking/raw_socket_utils.py`
- Create: `evillimiter/networking/app_parsers.py`, `tests/unit/test_app_parsers.py`

**Interfaces:**
- Produces:
  - `DhcpMessage(client_mac, message_type, hostname, option_55: tuple[int,...], max_message_size, vendor_class, client_id_hash)`
  - `parse_dhcp(udp_payload) -> Optional[DhcpMessage]`
  - `DnsQuestion(name, qtype, qclass)`, `DnsRecord(name, rtype, ttl, value)`, `DnsMessage(txid, is_response, questions, answers)`
  - `parse_dns(udp_payload) -> Optional[DnsMessage]` (all questions/answers, label compression bounded to 16 pointers)
  - `SsdpMessage(is_response, location, server, usn, st, nt)`, `parse_ssdp(udp_payload) -> Optional[SsdpMessage]`
  - `NdpMessage(kind: str, src_mac, src_ip, target_ip, router_lifetime: int = 0)` with kinds `na`, `ra`, `ns`; `parse_ndp(ipv6_payload: bytes) -> Optional[NdpMessage]` (RA exposes source link-layer MAC and router lifetime so discovery can learn gateway link-local).
  - `icmpv6_checksum(src_ip: str, dst_ip: str, icmp_payload: bytes) -> int`; `serialize_icmpv6_echo_request(...)`, `serialize_neighbor_advertisement(src_mac, src_ipv6, target_ipv6, target_mac, override=True)`, `serialize_router_advertisement(src_mac, src_ipv6, router_lifetime)`; fixed `serialize_ipv6_router_solicitation` and `parse_ipv6_neighbor_advertisement` option offset/checksum; `parse_ipv6_ndp`/`parse_ndp` use correct offsets.
  - `mac_to_bytes`, `ip_to_bytes`, existing helpers retained.

- [ ] **Step 1: Write failing tests**:
  - DHCP golden packet with option 55 `[1,3,6,15]`, hostname, max size, vendor class, option 61; BOOTP `chaddr` equals source MAC; malformed option length returns None.
  - DNS compressed response with 2 questions/3 answers returns all records; pointer loop returns None (no hang); truncated name returns None.
  - mDNS PTR/SRV/TXT golden returns all; SSDP request/response parses headers and ignores body garbage.
  - ICMPv6 checksum verifies: building Echo/NA/RS/RA payloads yields checksum over pseudo-header; `parse_ndp` finds source link-layer option at correct wire offset for NA and RA; checksum of full ICMPv6 message sums to zero; RA router lifetime and source MAC round-trip.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `app_parsers.py` and patch `raw_socket_utils.py` (remove hardcoded `fe80::1` assumptions; checksum function; NA/RA encoders with options). Keep parse functions free of socket/network operations.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add application parsers and icmpv6 utilities"`.

---

### Task 5: PacketBus

**Files:**
- Create: `evillimiter/networking/packet_bus.py`, `tests/unit/test_packet_bus.py`, extend `tests/fakes.py` with `FakePacketBus`

**Interfaces:**
- Consumes: parsers from Tasks 3–4
- Produces:
  - `PacketKind(Enum)`: `ARP, IPV4, IPV6, DHCP, DNS, MDNS, SSDP, NDP, ALL`
  - `LinkDirection(Enum)`: `TO_LOCAL, FROM_LOCAL, FOREIGN`
  - `PacketFrame(timestamp, interface, direction, wire_len, ethernet: EthernetFrame, arp, ipv4, ipv6, udp, dhcp, dns, ssdp, ndp)`
  - `BusStats(received, dispatched, dropped, callback_errors)`
  - `Subscription.cancel()`
  - `PacketBus(interface, *, local_mac: str, socket_factory=None, filter_bpf: bool = True)` with `start()`, `stop(timeout=2.0)`, `subscribe(kind, callback) -> Subscription`, `add_timer(interval, callback) -> Subscription`, `send_frame(raw: bytes) -> None`, `stats`
  - `FakePacketBus`: same subscribe/add_timer/send_frame, `.emit(frame)`, `.tick_timers()`, `.sent`, `.subscriptions`

- [ ] **Step 1: Write failing tests** using fake socket that returns queued raw frames / raises `socket.timeout`:
  - one socket bound once; `send_frame` sends exact bytes; direction classified `TO_LOCAL`/`FROM_LOCAL`/`FOREIGN` by local MAC.
  - ARP frame delivered only to ARP/ALL subscribers; DNS response to DNS only when UDP port 53; SSDP to SSDP.
  - VLAN frame parsed correctly; malformed frame increments dropped, no exception.
  - callback raising does not stop loop and increments `callback_errors`; timer fires at interval controlled by fake clock.
  - BPF setsockopt failure falls back to user-space filtering; stop is idempotent and closes socket.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** single dispatcher thread with `settimeout` based on next timer (<=50 ms), reusable `recv_into` buffer, copy to bytes frame data before callbacks, per-subscriber try/except, bounded stats counters, optional classic BPF attach (`SO_ATTACH_FILTER`) with fallback.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add unified packet bus"`.

---

### Task 6: Host model and registry

**Files:**
- Rewrite: `evillimiter/networking/host.py`
- Create: `evillimiter/networking/host_registry.py`, `tests/unit/test_host_model.py`, `tests/unit/test_host_registry.py`

**Interfaces:**
- Consumes: `HostAddress`, `PolicySpec`, `Direction`, `PolicyKind` from Task 2; `BitRate` from utils
- Produces:
  - `HostState(Enum)`: `ACTIVE, GHOST, STALE`; `NameSource(Enum)`: `DHCP, MDNS, NETBIOS, SSDP, DNS, MANUAL`
  - `HostFingerprint(dhcp_option_55, dhcp_hash, dhcp_max_message_size, dhcp_vendor_class, dhcp_client_id_hash, mdns_services, upnp_model, netbios_name)`; `dhcp_hash = sha256(bytes(option_55)).hexdigest()` when non-empty else None
  - `Host`: `mac`, `addresses` tuple, `primary_ip`, `ip` read-only property, `vendor`, `name`, `name_source`, `fingerprint`, `state`, `first_seen`, `last_seen`, `upload_policy`, `download_policy`, `spoofed`, `watched`, derived `blocked`/`limited`, `randomized_mac`, `add_addresses(addresses, now)`, `remove_addresses(addresses, now)`, `prune_addresses(now, ttl=900.0)`, `merge_name(name, source)`, `merge_fingerprint(updates)`, `policy_for(direction)`, `set_policy(direction, spec)`, `to_public_dict()`
  - `HostObservation(mac, addresses=(), name=None, name_source=None, vendor=None, fingerprint=None, observed_at: Optional[float]=None)`
  - `HostUpdateKind(Enum)`: `NEW, UPDATED, ADDRESSES, GONE`
  - `HostUpdate(kind, host, old_addresses: tuple[HostAddress,...], new_addresses: tuple[HostAddress,...], reason: str = "")`
  - `HostRegistry`: `observe(obs: HostObservation) -> HostUpdate`, `get_by_mac`, `get_by_address`, `snapshot()`, `mark_gone(mac) -> Optional[HostUpdate]`, `sweep_states(now, *, active_timeout=120.0, ghost_timeout=600.0) -> list[HostUpdate]`, `prune_addresses(now, *, ttl=900.0) -> list[HostUpdate]`, `add_listener(callback) -> Subscription`, `address_index() -> dict[tuple[int, int], Host]` (key `(family, ip_int)` to avoid IPv4/IPv6 int collisions; copy); protected by RLock; equal/hash by normalized MAC.

- [ ] **Step 1: Write failing tests**:
  - MAC normalization, duplicate MAC collapses into one Host; two MACs never merge by fingerprint; name precedence `dhcp > mdns > netbios > ssdp > dns > manual` (lower-priority does not overwrite higher; manual only fills empty); vendor never writes name.
  - Multi-address IPv4+IPv6 updates produce `ADDRESSES`; removing IPv4 leaves IPv6-only host with `ip == ipv6`; `randomized_mac` true for first-octet bit `0x02`; IPv6 host sorts safely by `(family, ip_int)`.
  - Address conflict: second MAC reports same IP with newer observation -> address moves to new host, old host loses it, both emit `ADDRESSES`, address_index single owner new MAC; shared IP later reconciliation is tested in Limiter.
  - `sweep_states`: ACTIVE until 120 s, STALE at ≥120 s (UPDATED), GHOST/GONE at ≥600 s emitted once; observation resets to ACTIVE; scan absence alone does not mark GONE; `prune_addresses` removes addresses older than TTL with ADDRESSES and keeps fresh ones.
  - Registry events: NEW once, UPDATED for changed metadata, ADDRESSES for set change, GONE after mark_gone; listener exception isolated; address_index returns old/new maps without mutating internal state.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `host.py`, `host_registry.py` (per-address timestamps, ownership index latest-wins, state sweep, pruning). Do not import controller/limiter; registry never runs commands.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "rebuild host model and registry"`.

---

### Task 7: FirewallBackend (directional ipset + rules, rollback)

**Files:**
- Create: `evillimiter/networking/firewall.py`, `tests/unit/test_firewall_backend.py`

**Interfaces:**
- Consumes: `CommandRunner`, `Direction`, `HostAddress`, `PolicyApplyError`
- Produces:
  - `FirewallSetNames(out4="evillimiter_v2_block_out", in4="evillimiter_v2_block_in", out6="evillimiter_v2_block6_out", in6="evillimiter_v2_block6_in")`
  - `MembershipChange(set_name: str, address: str, add: bool)`
  - `FirewallPreflight(missing: tuple[str,...], ipset_ok: bool, ipv6_ok: bool)`
  - `FirewallBackend` abstract: `preflight() -> FirewallPreflight`, `set_name(direction: Direction, family: int) -> str`, `ensure_rules() -> None`, `apply_membership(changes: Sequence[MembershipChange]) -> None`, `snapshot(sets: Iterable[str]) -> dict[str, frozenset[str]]`, `restore_snapshot(snapshot) -> None`, `remove_owned_rules() -> None`, `destroy_owned_sets() -> None`, `list_owned_rules() -> tuple[tuple[str,...],...]`
  - `IpSetFirewallBackend(runner, names=FirewallSetNames())`: creates sets `hash:ip family inet|inet6 -exist`, rules in FORWARD matching set `src`/`dst` with comment `evillimiter-v2` (TCP reset + generic reject), batch `ipset restore -exist` via stdin; `SequentialFirewallBackend(runner)`: tracked exact per-IP reject rule argv lists fallback.
  - `make_firewall_backend(runner) -> FirewallBackend` (ipset if preflight ok else sequential; raises `PreflightError` if iptables missing)

- [ ] **Step 1: Write failing tests** with `FakeCommandRunner`:
  - `set_name(OUTGOING,4)` -> `out4`; `set_name(INCOMING,6)` -> `in6`.
  - ensure_rules checks `iptables -C`/`ip6tables -C` then `-A` with `-m set --match-set <set> src|dst`, comment, reject specs exactly; idempotent on second call.
  - apply_membership with two adds + one remove produces exactly one `ipset restore -exist` call whose stdin lines are `add <set> <ip>` / `del <set> <ip>`; empty changes = zero calls.
  - failure on restore: `snapshot` called, `restore_snapshot` issued, raises `PolicyApplyError`, no state returned as success.
  - missing ipset binary -> sequential backend uses tracked rules, remove_owned_rules only deletes tracked argv lists; destroy_owned_sets no-op.
  - IPv6 sets create with `family inet6` and rules use `ip6tables`.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `firewall.py`; all argv lists; no shell strings; `preflight` uses `shutil.which` via runner? inject locator if needed.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add transactional directional firewall backend"`.

---

### Task 8: TcController and argv rule builders

**Files:**
- Rewrite: `evillimiter/networking/rule_generator.py`
- Create: `evillimiter/networking/traffic_control.py`, `tests/unit/test_tc_controller.py`, `tests/unit/test_rule_generator.py`

**Interfaces:**
- Consumes: `CommandRunner`, `HostAddress`, `Direction`, `LimitProfile`, `PolicyApplyError`, `BitRate`
- Produces:
  - `RuleGenerator` now returns argv lists (`list[str]`), not shell strings: `iptables_mark(action, table, chain, address, mark, match_flag, family=4)`, `tc_root_add(interface)`, `tc_default_class_add(interface, class_id=30, rate="100gbit")`, `tc_class_add(interface, class_id, rate, burst_bytes)`, `tc_filter_add(interface, limit_id, family)`, `tc_filter_del(interface, limit_id)`, `tc_netem_add(interface, class_id, delay_ms, jitter_ms, loss_pct)`, `tc_qdisc_del(interface, handle)`, `tc_root_del(interface)`
  - `RootState(Enum)`: `ABSENT, OWNED, LEGACY, FOREIGN`
  - `TcController(interface, runner, *, root_handle="10:", id_pool=None)`:
    - `probe_root() -> RootState` (parse `tc -j qdisc show dev IFACE`; if `-j` fails/empty, parse text `qdisc htb 10:`; owned if root handle `10:` + htb; legacy if root handle `1:` + htb + default `30`; absent if no root/noqueue; else foreign)
    - `ensure_root() -> None` (raise `PolicyApplyError` if foreign or legacy with `--flush` instruction; create root + reserved default class `10:30` idempotently, default class excluded from ID pool)
    - `preflight() -> RootState`
    - `add_shape(limit_id: int, addresses: Sequence[HostAddress], direction: Direction, rate: BitRate, profile: LimitProfile) -> None`
    - `remove_shape(limit_id: int, addresses: Sequence[HostAddress], direction: Direction, profile: LimitProfile) -> None`
    - `cleanup_owned() -> None` (delete root only if `probe_root()==OWNED`)
    - `remove_legacy_root() -> bool` (delete root only if `probe_root()==LEGACY`, used by janitor flush)
    - `burst_bytes(rate: BitRate) -> int` (10 ms bucket, floor 1600: `2mbit` -> 2500, `100kbit` -> 1600)
    - `netem_params(rate: BitRate) -> tuple[int,int,int]` (`<50kbps` -> 200,100,20; `<500` -> 150,80,10; `<2000` -> 100,50,5; else 50,25,2)

- [ ] **Step 1: Write failing tests**:
  - `burst_bytes` values above; `netem_params` boundaries at 49/50/499/500/1999/2000 kbps.
  - `probe_root`: fake runner outputs JSON `[{"kind":"htb","handle":"10:","root":true}]` -> OWNED; noqueue -> ABSENT; `handle":"1:" default 30` -> LEGACY; `handle":"1:" default 0` and other handles -> FOREIGN; `ensure_root` on FOREIGN raises; on LEGACY raises mentioning `--flush`; sends no root add on failure.
  - `ensure_root` on ABSENT creates `tc qdisc add ... root handle 10: htb default 30` then default class `tc class add ... parent 10: classid 10:30 htb rate 100gbit ceil 100gbit`, and idempotently skips existing class; ID allocator never returns 30.
  - `add_shape` upload: mark `iptables -t mangle -A POSTROUTING -s 10.0.0.5 -m comment --comment evillimiter-v2 -j MARK --set-mark 0x1` (and ip6tables for v6), class `tc class add ... parent 10:0 classid 10:1 htb rate 2mbit ceil 2mbit burst 2500`, filters per family `protocol ip|ipv6 ... prio 1 handle 1 fw flowid 10:1`; download uses PREROUTING `-d`.
  - STEALTH adds netem only after class/filter, with mapped params and unique handle; SHAPE sends no netem.
  - mid-sequence failure runs inverse commands for already-applied commands in reverse and raises; `remove_shape` order filter/netem -> class -> mark delete.
  - `cleanup_owned` deletes root only on OWNED; `remove_legacy_root` deletes only on LEGACY.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** argv builders and controller; convert every legacy `RuleGenerator` call site only when its module is rewritten in later tasks (temporary compatibility wrapper allowed only inside this task if needed, no shell string).
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "rebuild tc controller with ownership and rollback"`.

---

### Task 9: Transactional Limiter

**Files:**
- Rewrite: `evillimiter/networking/limit.py`, create `tests/unit/test_limiter.py`

**Interfaces:**
- Consumes: Tasks 2, 6, 7, 8
- Produces:
  - `AppliedPolicy(kind: PolicyKind, rate: Optional[BitRate], profile: LimitProfile, addresses: frozenset[HostAddress], limit_id: Optional[int])`
  - `HostKernelState(upload: Optional[AppliedPolicy], download: Optional[AppliedPolicy])`
  - `Limiter(interface, runner=None, *, firewall=None, tc=None)`:
    - `preflight() -> None`
    - `apply(host: Host, direction: Direction, spec: PolicySpec) -> None`
    - `clear(host: Host, direction: Direction) -> None`
    - `refresh_addresses(host: Host, old: Sequence[HostAddress], new: Sequence[HostAddress]) -> None`
    - `apply_many(hosts: Sequence[Host], direction: Direction, spec: PolicySpec) -> None`
    - `state(host: Host) -> HostKernelState`
    - `cleanup() -> None` (clear all, remove owned rules + destroy sets; does not delete foreign/root qdisc)
  - Firewall membership is computed as desired aggregate of active host states with refcount per `(set_name, address)`; clearing a host only emits `del` when the last active state referencing that address is gone.

- [ ] **Step 1: Write failing tests**:
  - `apply(host, OUTGOING)` adds all host addresses of each family to `out4`/`out6`; `INCOMING` to `in4`/`in6`; `BOTH` to both; only one ipset restore call for all sets (set families keyed `(family, ip_int)` in monitor/registry; no address int collision).
  - `apply(limit, OUTGOING)` with SHAPE: ensures no block membership remains for that direction, allocates id (never 30), calls `tc.add_shape`; state records kind/rate/addresses; host has independent upload/download states (limit upload + block download simultaneously).
  - failure in firewall or tc raises `PolicyApplyError` and leaves `state(host)` unchanged; `apply_many` with 10 hosts produces 1 membership batch and 0 sequential iptables; if tc fails for host 3, hosts 1-2 rolled back and state unchanged for all.
  - shared-IP refcount: two hosts block same address; clearing one host sends no `del` for that set/address; clearing second sends `del`; address reassignment event removes old host member only after refcount zero.
  - `clear(OUTGOING)` leaves download state intact; `clear(BOTH)` clears both; `clear` on unconfigured host is no-op.
  - `refresh_addresses`: adds new membership/marks before removing old; failed add keeps old state; success replaces address set without changing policy kind/rate.
  - `cleanup` calls remove shapes, owned rule removal, set destroy; no cleanup of unrelated commands.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** per-host state dict keyed by MAC; allocate ids 1..999 excluding 30 with release; maintain `membership_refcount: dict[(set_name, address), int]` and diff desired aggregate to backend batches; transactional helpers snapshot/rollback; `apply_many` batches block membership and rolls back tc on failure. `Direction` re-exported for existing imports; old `HostLimitInfo`/batch functions removed after call sites updated (menu task later can still import `Limiter`, `Direction`).
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "make limiter directional and transactional"`.

---

### Task 10: ARP/NDP spoofer rewrite

**Files:**
- Rewrite: `evillimiter/networking/spoof.py`, create `tests/unit/test_spoofer.py`

**Interfaces:**
- Consumes: `Host`, `BandwidthMonitor` (protocol `.snapshot(host)`), `raw_socket_utils`, Task 4 NA/RA serializers
- Produces:
  - `SpooferStatus(running: bool, hosts: int, interface_failures: int, host_failures: dict[str,int], ipv6_mitm_available: bool)`
  - `ARPSpoofer(interface, gateway_ip, gateway_mac, *, local_mac: str, gateway_ipv6: Optional[str]=None, local_ipv6: Optional[str]=None, monitor=None, packet_sender: Optional[Callable[[bytes],None]]=None, on_interface_failure: Optional[Callable[[],None]]=None, enable_ipv6_forwarding: Optional[Callable[[],None]]=None, restore_ipv6_forwarding: Optional[Callable[[],None]]=None, clock=time.monotonic, socket_factory=None)` with `start()`, `stop(timeout=2.0)`, `add(host)`, `remove(host, restore=True)`, `update_host(host, old_primary_ip: Optional[str]=None, old_ipv6_addresses: Sequence[str]=())`, `set_gateway_ipv6(address: Optional[str])`, `status()`
  - IPv6 MITM is enabled only when `gateway_ipv6` and `local_ipv6` are both present; otherwise `ipv6_mitm_available` is False and no NDP/RA frames are sent.

- [ ] **Step 1: Write failing tests** with fake packet sender/clock:
  - `add(host)` emits IPv4 poison frames both ways: to victim (ARP sender IP gateway, sender MAC gateway MAC, target victim) and to gateway (sender IP victim, sender MAC victim, target gateway), Ethernet src = local attacker MAC.
  - With gateway/local link-local set, `add(host)` also emits IPv6 frames: NA to victim mapping gateway link-local -> attacker MAC; NA to gateway mapping each victim unicast IPv6 -> attacker MAC; RA from attacker link-local with router lifetime 1800 and source link-layer option attacker MAC; parser-verified checksums/options; forwarding enable hook called once on first IPv6 host.
  - `gateway_ipv6`/`local_ipv6` missing: no IPv6 frames, no forwarding hook, `ipv6_mitm_available=False`.
  - `stop()` emits IPv4 dual restore frames and IPv6 corrective NAs plus RA lifetime 0 before sender/socket closes (fake sender raises after close marker); calls restore forwarding hook; then `running=False`, status empty. `remove(last_ipv6_host)` sends IPv6 restore and calls restore forwarding hook, but spoofer keeps running idle.
  - `update_host(host, old_ip, old_ipv6)`: restores old gateway mapping, rebuilds poison frames for new IPv4+IPv6, host remains active.
  - `remove(host, restore=False)` sends nothing restore; `remove(host, restore=True)` restores both sides.
  - per-host failure: sender raises for one host's frame; that host's failure increments/backoff, other host still receives frames; 5 consecutive socket errors (all sends fail) invoke `on_interface_failure` once; global failure counter absent.
  - Idle behavior: `start()` with zero hosts runs; adding/removing last host never stops/restarts socket; `stop` idempotent; no executor calls / `_pin_to_ecores` attribute.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** event loop on dedicated thread; public methods submit commands to the loop (wait with timeout); host cache stores ready IPv4 ARP and IPv6 NA/RA frame bytes; adaptive interval from monitor snapshot if provided, bounded 0.5–5.0 s + ±20% jitter; per-host backoff up to 30 s; socket-level errors separately counted; restores repeated 3x; start stays running idle; remove executor/pinning/global failure logic.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "rewrite spoofer with ndp support and safe restore"`.

---

### Task 11: BandwidthMonitor rewrite

**Files:**
- Rewrite: `evillimiter/networking/monitor.py`, create `tests/unit/test_monitor.py`

**Interfaces:**
- Consumes: `PacketBus` (or `FakePacketBus`), `PacketFrame`, `PacketKind`, `LinkDirection`, `Host`, `HostAddress`
- Produces:
  - `BandwidthSnapshot(upload_rate: BitRate, download_rate: BitRate, upload_total: ByteValue, download_total: ByteValue, upload_packets: int, download_packets: int)`
  - `BandwidthMonitor(interface, bus, *, local_mac: str, interval: float = 1.0, clock=time.monotonic)` with `start()`, `stop()`, `add(host)`, `remove(host)`, `replace_addresses(host, old, new)`, `snapshot(host) -> Optional[BandwidthSnapshot]`, `get(host) -> Optional[BandwidthSnapshot]` (alias, non-destructive)
- [ ] **Step 1: Write failing tests** using `FakePacketBus`:
  - `TO_LOCAL` frame src=host upload -> counts upload bytes=pkt total_length and packets=1, NOT Ethernet padding; `FOREIGN` frame ignored; `FROM_LOCAL` ignored (no double count).
  - download frame dst=host to local MAC counts download; IPv6 host address works; VLAN/IP options frame counted correctly.
  - `get()` called twice returns equal snapshots with same totals; no reset. Rate timer computes bytes/second (`BitRate`) from totals delta over interval without mutating totals; multiple reads during interval stable.
  - add/remove/replace_addresses hot swap map; removed host snapshot None; old IP no longer counted after replace, new IP counted.
  - self/gateway addresses not mapped; malformed frame ignored.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** subscribe to `IPV4`/`IPV6`; `handle_frame` on bus thread uses local copy-on-write `dict[(family, ip_int), Host]` map; `add_timer(interval)` samples totals into immutable snapshots; no per-packet `.get()` resets; no own thread/socket.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "fix bandwidth monitor with snapshots and ingress filtering"`.

---

### Task 12: MACAddressTracker on PacketBus

**Files:**
- Rewrite: `evillimiter/networking/tracker.py`, create `tests/unit/test_tracker.py`

**Interfaces:**
- Consumes: `PacketBus`, `PacketFrame`/`ArpMessage`, `Host`
- Produces:
  - `MACAddressTracker(bus)` with `start()`, `stop()`, `add_host(host, callback: Callable[[Host,str,str],None])`, `remove_host(host)`; subscribes `ARP`; no socket/thread creation.

- [ ] **Step 1: Write failing tests** with `FakePacketBus`:
  - valid ARP reply sender MAC tracked changes IP -> callback called once `(host, old, new)`; duplicate same new IP repeated does not refire; 250 ms debounce suppresses rapid duplicate; request op=1 and reply op=2 both accepted only with valid htype/ptype/length; invalid hw/proto/zero sender IP ignored.
  - callback exception isolated; remove_host stops callbacks; stop unsubscribes; start/stop idempotent; callback receives old IP from tracking record even if host mutated elsewhere.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** ARP subscription; byte-key MAC index; validate frame fields; update tracked current_ip before callback; callback contract doc non-blocking. Remove dead class `MACTrackingCallback` (controller owns reconciliation; if import compatibility needed, keep thin deprecated alias only if menu task not yet updated—remove in Task 21 call-site rewrite).
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "move mac tracker onto packet bus"`.

---

### Task 13: Passive DiscoveryEngine

**Files:**
- Create: `evillimiter/networking/discovery.py`, `tests/unit/test_discovery.py`

**Interfaces:**
- Consumes: `PacketBus`, `HostRegistry`, `HostObservation`, `HostFingerprint`, parsers
- Produces:
  - `DiscoveryEngine(bus, registry, *, include_ipv6: bool = True)` with `start()`, `stop()`; subscribes `ARP, DHCP, MDNS, SSDP, NDP`; translates frames to `registry.observe(HostObservation)`; all callbacks non-blocking.
  - Passive name extraction: DHCP option 12 -> `NameSource.DHCP`; mDNS SRV target/PTR service/TXT -> MDNS names/services; SSDP `SERVER` does not become hostname (no fetch here).

- [ ] **Step 1: Write failing tests** with `FakePacketBus`:
  - ARP request/reply with sender MAC/IP creates new host (not target) and address; DHCP frame creates/updates host by `chaddr` with Option 55 fingerprint hash, hostname, max size, vendor class, client id hash; mDNS packet with SRV/A/AAAA attaches name/addresses/services to existing host and creates new host if unknown; SSDP only updates last_seen/source mapping, no active network call; NDP NA/RA attaches IPv6 address to MAC.
  - gateway/attacker addresses ignored; malformed frames ignored; callback exceptions in registry isolated; stop unsubscribes all.
  - duplicate broadcast observation produces UPDATED (not NEW twice); passive discovery continues while idle.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `discovery.py`; compute DHCP fingerprint consistently (`sha256(bytes(option_55)).hexdigest()`); merge service names; no outbound sockets.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add passive continuous discovery engine"`.

---

### Task 14: Fingerprint enricher (safe SSDP fetch, NetBIOS)

**Files:**
- Create: `evillimiter/networking/enrich.py`, `tests/unit/test_enricher.py`

**Interfaces:**
- Consumes: `PacketBus`, `HostRegistry`, parsers, `CommandRunner`? NetBIOS uses UDP socket factory not shell; `clock`
- Produces:
  - `Fetcher = Callable[[str, str], Optional[str]]` (location, sender_ip) -> body (bounded, no redirects/proxy)
  - `safe_http_fetcher(location: str, sender_ip: str, *, timeout=1.0, max_bytes=65536) -> Optional[str]`: only `http`, host must equal sender IP, no redirects, direct `http.client`/socket, max bytes.
  - `decode_netbios_nbstat(payload: bytes) -> Optional[str]`
  - `HostEnricher(bus, registry, *, fetcher=None, netbios_resolver=None, max_fetch_workers=2, max_netbios_workers=4, cache_ttl=600.0, clock=time.monotonic)`:
    - `start()`, `stop()`, `set_active(allowed: bool)`
    - `probe_netbios(hosts: Sequence[Host], timeout: float = 1.0) -> None` (bounded pool, joins or returns after timeouts)
    - `parse_upnp_model(body: str) -> Optional[str]` (`<friendlyName>` or `<modelName>`, sanitized, max length 128)
  - bounded SSDP fetch on bus event when active and host known; cache by location TTL 10 min; max 2 concurrent via semaphore; fetch errors logged/rate-limited, never crash bus.

- [ ] **Step 1: Write failing tests**:
  - `safe_http_fetcher` rejects https/file/redirect/location host != sender IP; truncates body at 64KiB; called with fake fetcher returning XML with friendlyName -> host.fingerprint.upnp_model/name set via registry with source? SSDP name source `SSDP`? Use `friendlyName` as name source `SSDP`; vendor remains.
  - concurrent queue of 5 SSDP packets never exceeds 2 active fetches (fake fetcher tracks current/max); cache prevents second fetch for same location within TTL, refetches after TTL.
  - inactive (`set_active(False)`) does no fetch and no NetBIOS queries.
  - NetBIOS NBSTAT golden decode returns name; malformed labels return None; `probe_netbios` respects worker bound and timeout, ignores whitelisted/missing names? (probe all with no name, returns).
  - `parse_upnp_model` strips tags/newlines/control chars and caps length.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `enrich.py` with semaphore/pool/cache; no `urlopen`; no arbitrary proxy env. NetBIOS resolver uses UDP port 137 direct socket with timeout, transaction id check.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add safe fingerprint enrichment"`.

---

### Task 15: HostScanner core (IPC/ARP lifecycle, profiles, cancellation, JSON)

**Files:**
- Rewrite: `evillimiter/networking/scan.py`, create `tests/unit/test_scanner.py`

**Interfaces:**
- Consumes: `PacketBus`, `HostRegistry`, `HostEnricher`, `CommandRunner`, `raw_socket_utils`, `netaddr`, `HostAddress`
- Produces:
  - `ScanProfile(Enum)`: `BALANCED, STEALTH, PASSIVE`
  - `ScanOptions(iprange=None, profile=BALANCED, fingerprint=True, include_ipv6=True, passive_duration=5.0, max_hosts=4096, show_progress=False, background=False)`
  - `ScanStats(candidates, probed, retries, answered, passive_discovered, duration_seconds, cancelled, truncated)`
  - `ScanResult(hosts: tuple[Host,...], stats: ScanStats)`
  - `HostScanner(interface, gateway_ip, attacker_ip, local_mac, bus, runner, registry, *, enricher=None, clock=time.monotonic, sleep=time.sleep)`:
    - `scan(options: ScanOptions, cancel: Optional[threading.Event]=None, progress: Optional[Callable[[int,int],None]]=None) -> ScanResult`
    - `probe_host(host: Host, timeout: float = 1.0) -> bool` (unicast/broadcast targeted ARP for watcher)
    - `start_background()`, `stop_background()` (passive engine only; no Scapy loops)
  - `render_scan_json(result, interface, gateway_ip) -> dict` schema version 1 (hosts list: mac, ipv4, ipv6, name, name_source, vendor, state, randomized_mac, policy; stats).

- [ ] **Step 1: Write failing tests** using fake bus + fake runner + fake clock:
  - source IP in sent ARP frame == `attacker_ip`, not hostname; `os.popen` never used (no import/string); neighbor cache seeded by `runner` `ip neigh show dev ...` output parsed (valid lines only).
  - balanced sweep sends one ARP request per candidate with pacing 5 ms; replies (fake bus emits ARP replies) remove from pending; finishes immediately when all answered (< total fixed timeout); retries only unanswered max 2 at 500 ms; stats counts correct.
  - profile STEALTH: shuffled order (seeded/random injected? assert jitter sleep in [0.015,0.060], no multicast/fingerprint active probes, no fetch/NetBIOS calls); PASSIVE: zero `send_frame` calls, waits `passive_duration`, returns hosts observed via bus during window.
  - `max_hosts`: `/16` with default 4096 raises `ScanError`; `/24` OK; cancel event stops within one probe and returns `cancelled=True`; progress callback called not more than 10 Hz.
  - callback passive subscribed before first send; background start/stop idempotent; stats reset each scan; scan does not call registry GONE/free or mutate policies; existing host policy preserved.
  - `render_scan_json` contains required keys and no color/logger output; IPv6-only host serializes without error.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `scan.py` (only IPv4 active path now; IPv6 active path stubbed behind `include_ipv6` helper added next task); remove duplicate `_get_mac_vendor`/`_netbios_query` and dead `_passive_scan`/`_resolve_host_info`/`_upnp_query`/`_mdns_query`; use `app_parsers`/`enrich`; no Scapy in scan hot path; compute candidates lazily via `netaddr.IPNetwork.iter_hosts()` without materializing huge list; guard `attacker_ip`, gateway.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "rewrite scanner lifecycle and profiles"`.

---

### Task 16: IPv6 discovery integration

**Files:**
- Modify: `evillimiter/networking/scan.py`, `evillimiter/networking/raw_socket_utils.py`, `evillimiter/networking/app_parsers.py`, `evillimiter/networking/utils.py`
- Create: `tests/unit/test_scanner_ipv6.py`

**Interfaces:**
- Consumes: Task 4 ICMPv6 helpers, Task 6 host addresses, Task 10 spoofer, Task 15 scanner
- Produces:
  - `network_utils.get_interface_link_local_ipv6(interface) -> Optional[str]` (via `netifaces` AF_INET6 link-local)
  - `network_utils.resolve_gateway_link_local_ipv6(interface, runner) -> Optional[str]` (parse `ip -6 route show default dev IFACE` argv command; fallback to gateway link-local learned by DiscoveryEngine from RA)
  - HostScanner `_scan_ipv6_active(options, cancel)` using interface link-local source, sends bounded ICMPv6 Echo Requests to `ff02::1` (and unicast retry to discovered link-local addresses) via bus, only in BALANCED and `include_ipv6`; parses Echo Reply + NDP NA/RA; attaches IPv6 addresses by MAC to existing/new hosts; no IPv4 sort mixing.
  - `NetworkRuntime` (Task 21) passes `local_ipv6=...`, `gateway_ipv6=...` into `ARPSpoofer`; missing either reports `ipv6_mitm_available=False`.

- [ ] **Step 1: Write failing tests**:
  - no link-local source -> skip active IPv6 with warning reason in stats (no `fe80::1` frame); with fake link-local sends frame with correct checksum and scope; receives Echo Reply from MAC -> host has IPv6; passive NA/RA -> IPv6 address attached with per-address `last_seen`; STEALTH/PASSIVE send zero IPv6 multicast packets; `include_ipv6=False` disables.
  - `resolve_gateway_link_local_ipv6` parses exact `ip -6 route show default dev eth0` output via fake runner; invalid/missing output returns None without shell.
  - IPv4 + IPv6 hosts returned in deterministic `(family, ip_int)` order; no ValueError from `split(".")`; privacy address churn produces ADDRESSES event and pruned address disappears from host result.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** IPv6 helpers; replace broken `_ipv6_scan`; ensure no `fe80::1` literal remains in scanner; reconcile discovered gateway link-local with controller/spoofer.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add ipv6 discovery using link-local source"`.

---

### Task 17: HostWatcher rewrite

**Files:**
- Rewrite: `evillimiter/networking/watch.py`, create `tests/unit/test_watcher.py`

**Interfaces:**
- Consumes: `PacketBus`, `HostRegistry`, `HostScanner`, parsers
- Produces:
  - `WatchLogEntry(timestamp, host_mac, domain, activity, source_ip)`
  - `HostWatcher(bus, registry, scanner, *, clock=time.monotonic, log_limit=100, probe_backoff=(5.0, 10.0, 30.0))` with `start()`, `stop()`, `add(host)`, `remove(host)`, `record_reconnection(host, old_ip, new_ip)`, `log_snapshot() -> tuple[WatchLogEntry,...]`, property `log_list`
  - subscribes registry listener + `DNS` on bus; `_classify_domain_activity(domain)` static/helper retained; targeted `scanner.probe_host` timer with exponential backoff for watched/ghost hosts; no Scapy, no full-subnet scan.

- [ ] **Step 1: Write failing tests**:
  - DNS query/response event for watched host appends log entry with domain/activity/source IP; log never exceeds `log_limit` (oldest dropped); repeated identical domains don't explode? one entry per query packet accepted; malformed DNS ignored.
  - reconnect via registry `UPDATED`/`ADDRESSES` calls `record_reconnection(host, old_ip, new_ip)` with correct old/new; `record_reconnection` log entry correct (regression: previously recorded new_host as old host).
  - targeted probe timer only calls `probe_host` for watched, STALE, or GHOST hosts, backoff 5/10/30, max 30; unsubscribes on stop; no active full scan call (`_active_scan_broadcast` never called).
  - stop idempotent; no `scapy` import in module.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** watcher using bus/registry; `add` sets host.watched via registry/controller? Watcher only observes; menu/controller sets watched. On reconnect events it invokes callback? If implementation needs controller notification, add optional `on_reconnect: Callable[[Host,str,str],None]` param; default records log. Plan interface include optional callback: `HostWatcher(..., on_reconnect: Optional[Callable[[Host,str,str],None]] = None)`. Include in implementation.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "rewrite watcher without active subnet sweeps"`.

---

### Task 18: HostController worker and reconciliation

**Files:**
- Create: `evillimiter/networking/controller.py`, `tests/unit/test_controller.py`

**Interfaces:**
- Consumes: Tasks 5–12, 17; `PolicySpec`, `Direction`
- Produces:
  - `PolicyProvider` protocol: `handle_discovery(host)`, `handle_lost(host)`, `tick(now)`
  - `HostController(interface, gateway_ip, gateway_mac, attacker_ip, bus, registry, spoofer, limiter, monitor, tracker, watcher, *, clock=time.monotonic, tick_interval=0.5)`:
    - `start()`, `shutdown()` (idempotent)
    - `set_policy_provider(provider)`
    - `call(fn: Callable[[], T], timeout: float = 10.0) -> T` (runs on worker and waits; reentrant if called from worker)
    - `enqueue(fn: Callable[[], None]) -> None`
    - `register_host(host)`, `unregister_host(host)`, `apply_effective(host, direction, spec) -> None`, `free(host, direction=Direction.BOTH) -> None`, `handle_addresses_changed(host, old, new) -> None`, `shutdown()`
    - starts spoofer once and leaves it running idle; starts registry listener; on `NEW`/`UPDATED`/`ADDRESSES`/`GONE` enqueues serialized handler; on worker loop every `tick_interval` calls `registry.sweep_states(clock())`, `registry.prune_addresses(clock())`, then `provider.tick(clock())`.

- [ ] **Step 1: Write failing tests** with fake components in `tests/fakes.py` (recording calls):
  - `start()` calls spoofer.start once; with zero hosts spoofer stays running (never stopped when last host freed); `apply_effective(BLOCK, BOTH)` starts spoofer add + limiter.apply + monitor.add + tracker.add; clearing one direction (`NONE`) updates limiter only for that direction; when no policy/watch remains removes host from spoofer/monitor/tracker while spoofer stays running idle.
  - address change sequence exact order: `spoofer.update_host(host, old_primary, old_ipv6)` → `limiter.refresh_addresses(host, old, new)` → `monitor.replace_addresses(host, old, new)` → provider notified; old primary no longer in any component.
  - `NEW` event triggers provider.handle_discovery on worker; provider exception logged and does not kill worker; `GONE` clears limiter/monitor/tracker/spoofer active state and calls provider.handle_lost while persisted/manual binding remains; re-discovery returns ACTIVE and re-applies policy.
  - Worker tick invokes registry state sweep and address prune before provider tick; ACTIVE→STALE→GHOST transitions emitted by registry only (no instant GONE on scan absence).
  - `shutdown` order: stop policy ticks/provider → watcher stop → tracker stop → spoofer.stop (before limiter.cleanup) → limiter.cleanup → monitor stop → bus stop; called twice executes once; a component failure still continues cleanup and raises/report summary.
  - `call` from another thread runs on worker thread id; public methods safe concurrently; `free` clears both policies and removes host from monitor/tracker/spoofer while spoofer stays running idle.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `controller.py`: `queue.Queue`, one daemon worker loop with `queue.get(timeout=tick_interval)`; internal methods assume worker thread; public wrappers use `call`; registry listener subscribes after start; exceptions captured/logged, cleanup sequence with try/finally per step; GONE clears active kernel/monitor/spoofer state but not policy bindings; no direct kernel/net I/O in bus callbacks.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add serialized host controller and reconciliation"`.

---

### Task 19: PolicyStore and audit

**Files:**
- Create: `evillimiter/networking/policy_store.py`, `tests/unit/test_policy_store.py`

**Interfaces:**
- Consumes: `PolicySpec`, `Direction`, `ScheduleWindow`, `parse_duration` (serialization)
- Produces:
  - `WhitelistEntry(kind: Literal["mac","ip","fingerprint"], value: str)` (fingerprint value must be canonical 64-char lowercase hex `dhcp_hash`)
  - `StoredBinding(mac: str, dhcp_hash: Optional[str], direction: Direction, spec: PolicySpec, created_at: float, updated_at: float)` (MAC-keyed; `dhcp_hash` optional same-MAC guard, validated canonical 64-hex or None)
  - `PolicyStoreData(bindings: tuple[StoredBinding,...]=(), groups: dict[str, frozenset[str]]={}, whitelist: tuple[WhitelistEntry,...]=())`
  - `default_state_dir() -> Path` (`$XDG_STATE_HOME/evillimiter` or `~/.local/state/evillimiter`)
  - `PolicyStore(state_dir: Optional[Path]=None)`:
    - `load() -> PolicyStoreData` (missing -> empty; corrupt or unsupported schema -> rename `policy.json.corrupt-<timestamp>` and empty with warning)
    - `save(data: PolicyStoreData) -> None` (atomic tmp + fsync + replace, 0600, dir 0700)
    - `append_audit(event: dict) -> None` (`audit.jsonl`)
    - `read_audit(limit: int) -> list[dict]` (last N valid lines; corrupt lines skipped)
  - file format JSON `{"schema_version": 1, "bindings": [...], "groups": {...}, "whitelist": [...]}`; bindings serialize `dhcp_hash` field, never cross-MAC identity fields.

- [ ] **Step 1: Write failing tests**:
  - round-trip all fields incl `ScheduleWindow`, `PolicySpec` rate/profile/quota/expires_at, `dhcp_hash`; direction bits; groups sorted; whitelist incl fingerprint canonical hash.
  - validation rejects non-canonical dhcp_hash (wrong length/uppercase/non-hex) and invalid whitelist kind.
  - file mode 0600, dir 0700; repeated save leaves no temp files; corrupt JSON renamed and load returns empty; unknown schema version renamed to `policy.json.corrupt-<ts>` and load returns empty with warning without overwriting source.
  - audit append/read limit preserves order, skips malformed lines; no secrets test (rate strings only).
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** store; serialize bytes size as int, schedule as days list + minutes, expires_at float/None, dhcp_hash field. Use `os.open`/`os.chmod` safely.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add atomic policy store and audit log"`.

---

### Task 20: PolicyManager (effective policy, TTL, schedule, quota, groups, whitelist, monopoly, undo)

**Files:**
- Create: `evillimiter/networking/policy.py`, `tests/unit/test_policy.py`

**Interfaces:**
- Consumes: `PolicyStore`, `HostController`, `HostRegistry`, `BandwidthMonitor`, `PolicySpec`, `Direction`, `PolicyKind`, `PolicyApplyError`
- Produces:
  - `EffectivePolicy(upload: PolicySpec, download: PolicySpec, reason: dict[Direction, str])`
  - `PolicyManager(store: PolicyStore, controller: HostController, registry: HostRegistry, monitor: BandwidthMonitor, *, clock=time.time)`:
    - `load() -> None` (loads persisted data; never applies before hosts exist)
    - `handle_discovery(host) -> None` (worker thread; applies whitelist/persisted/monopoly to new host)
    - `handle_lost(host) -> None` (worker; marks ghost/lost in policy state without removing persistent bindings)
    - `apply_command(hosts: Sequence[Host], direction: Direction, spec: PolicySpec, *, persist: bool=False) -> None` (serialized via controller.call; records undo + audit only after successful controller.apply_effective; `expires_at` parsed before call; whitelist/gateway/attacker targets raise `PolicyApplyError` before kernel changes)
    - `clear_command(hosts, direction: Direction, *, remove_persisted: bool=True) -> None` (free; clears quota state; records undo)
    - `tick(now: Optional[float]=None) -> None` (worker; expires TTL bindings, schedule on/off, quota overrides; only calls controller.apply_effective on changes)
    - `evaluate(host, now: Optional[float]=None) -> EffectivePolicy` (pure against store/manual state/monitor snapshots)
    - `whitelist_add(entry)`, `whitelist_remove(entry)`, `whitelist_list()`
    - `group_create(name)`, `group_delete(name)`, `group_add(name, macs)`, `group_remove(name, macs)`, `group_list()`, `expand_targets(tokens, hosts) -> tuple[list[Host], ...]` (parse `@group` outside? Put target expansion here helper `expand_group(name, hosts) -> list[Host]`)
    - `set_monopoly(enabled: bool, excludes: Sequence[str]=())`
    - `undo() -> bool`
    - `audit(limit: int = 50) -> list[dict]`
    - `shutdown()` (flush store, stop quota bookkeeping)
  - Effective precedence: whitelist/implicit protection -> quota block override -> direct manual/persisted -> monopoly -> NONE. Gateway/attacker implicit protected (controller knows addresses; PolicyManager receives protected addresses? Add `protected_addresses: set[str]` or registry implicit via attacker/gateway args: `PolicyManager(..., protected=())`). Add ctor param `protected: Sequence[str] = ()`.

- [ ] **Step 1: Write failing tests**:
  - apply block both: controller.apply_effective called upload+download BLOCK; persist=True writes binding; failure from controller leaves store/undo unchanged and audit error; multi-host command rolls back already-applied hosts on later failure; whitelisted/gateway/attacker targets rejected before controller call.
  - limit upload only leaves download untouched; `free` default clears both, `free --upload` clears only upload and keeps persisted download binding.
  - fingerprint guard: binding MAC+dhcp_hash applies only when same MAC has matching hash; hash mismatch keeps binding stored but inactive and audits `fingerprint_mismatch` once per state change; a different MAC with identical hash never matches the binding; whitelist fingerprint entry exempts any host with that hash without merging hosts.
  - TTL: spec expires at now+60; `tick(now+61)` clears policy and removes persisted binding; audit contains `expired`; schedule inactive Monday 18:00 clears while window binding remains, active Monday 10:00 reapplies.
  - quota: limit with quota 1000 bytes; monitor snapshot total increases to 1001 across upload/download directions; tick switches to BLOCK both directions, audit `quota_exceeded`; `free` resets.
  - manual session overrides persisted binding; `undo` restores before policy and persisted entry; stack limit 20; audit entry `undo`; group `@ops` expands members at command time; new member not auto-blocked; whitelist persists; monopoly applies to current/new non-excluded host, `off` clears only monopoly policies and leaves manual/persisted.
  - `handle_lost` keeps manual/persisted bindings while active enforcement is cleared; rediscovery reapplies effective policy; `load` on empty before hosts applies nothing until `handle_discovery`.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `policy.py` state maps keyed by MAC: `manual: dict[mac, dict[Direction, PolicySpec]]`, `bindings`, `groups`, `whitelist`, `monopoly`; quota baselines keyed by (mac, binding/spec id) using monitor totals; undo stack of records with before/after per host direction + persisted flag; all mutations through `controller.call`; pure `evaluate` testable. Use `controller.apply_effective(host, Direction.OUTGOING, spec)` separately for upload/download; if second direction fails after first succeeded, roll back first before raising.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add policy manager with ttl schedule quota and undo"`.

---

### Task 21: NetworkRuntime wiring + CLI/menu rewrite

**Files:**
- Create: `evillimiter/networking/runtime.py`
- Modify: `evillimiter/menus/main_menu.py`, `evillimiter/menus/parser.py`, `evillimiter/evillimiter.py`, `evillimiter/console/io.py`, `evillimiter/console/shell.py`, `evillimiter/console/shell_optimized.py`, `evillimiter/common/globals.py`
- Create: `tests/unit/test_menu_commands.py`, `tests/unit/test_runtime.py`

**Interfaces:**
- Consumes: all previous tasks; `preflight`
- Produces:
  - `NetworkRuntime.create(interface, gateway_ip, gateway_mac, attacker_ip, *, state_dir=None, runner=None, socket_factory=None) -> NetworkRuntime`; fields `bus, registry, scanner, discovery, enricher, monitor, spoofer, limiter, tracker, watcher, controller, policy_manager, store, gateway_ipv6, local_ipv6`; methods `start()`, `shutdown()`, `preflight() -> PreflightReport`, property `ipv6_mitm_available`; resolves local/gateway IPv6 link-local via Task 16 helpers and passes them to spoofer (missing values leave v6 MITM unavailable without crashing).
  - `PreflightReport(ok: bool, missing_tools: tuple[str,...], messages: tuple[str,...])`
  - `MainMenu(..., runtime: Optional[NetworkRuntime]=None)` builds default runtime when not injected; handlers call runtime/controller/policy methods; no direct component wiring.
  - CLI commands/flags exactly per spec §8.12; `ScanProfile` conflict validation; `--duration`, `--quota`, `--schedule`, `--persist`, `--profile`, `--json`, `--passive`, `--no-ipv6`, `--max-hosts`, `--no-background`, `free --upload/--download`, group/whitelist/monopoly/undo/audit.
  - `evillimiter.apply_arguments(args)` / `process_arguments` runs preflight + startup recovery and `--flush` via `NetworkJanitor` (Task 22; in this task call hook if present).

- [ ] **Step 1: Write failing tests** using a `FakeRuntime` with recording methods:
  - parser accepts all legacy commands and new flags; conflicting `--stealth --passive` errors; invalid duration/quota/schedule errors before runtime call; target ID parsing supports number/IP/MAC/`@group`; whitelisted/gateway errors surface.
  - `_scan_handler` passes profile/options, uses `registry` snapshot, does NOT call free/clear on existing hosts; `--json` prints single valid JSON line and no progress; `scan --passive` passes `PASSIVE`.
  - `_block_handler`/`_limit_handler`/`_free_handler` delegate once to policy manager with direction bits and flags; `free` direction optional; `hosts` includes IPv6/name source/vendor/policy columns; `hosts --json` valid.
  - `monitor`/`analyze` use `snapshot()` (fake monitor asserts no reset/get side effect); `--interval 0`/negative rejected; `add` creates host with `name_source=MANUAL` when name provided; `monopoly`/`group`/`whitelist`/`undo`/`audit` call policy manager.
  - `--flush` path calls janitor.flush and returns; startup recovery calls preflight and reports missing tools without crashing traceback.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `runtime.py` (start order: bus → discovery/enricher → monitor → tracker → watcher → controller → load policy manager), rewrite `MainMenu` wiring/handlers, extend parser flags, update `evillimiter.py` args (`--flush` safe behavior, preflight before start). Also remove shell helpers: rewrite `console/shell.py` and `console/shell_optimized.py` as argv/CommandRunner wrappers with no `shell=True`, update `console/io.py` (`clear` via `subprocess.call(["clear"])`), and make `common/globals.py` use `shutil.which`/plain constants (no shell import). Ensure `scan` no longer creates/free hosts outside registry; `watch`/`monitor`/`analyze` handlers updated to new watcher/monitor.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "wire runtime and update cli for new scanning and policy engine"`.

---

### Task 22: CleanupManager, NetworkJanitor, runtime ownership marker, startup recovery and `--flush`

**Files:**
- Create: `evillimiter/networking/janitor.py`, `evillimiter/networking/state_marker.py`
- Modify: `evillimiter/networking/cleanup.py`, `evillimiter/networking/utils.py`, `evillimiter/networking/runtime.py`, `evillimiter/evillimiter.py`
- Create: `tests/unit/test_janitor.py`, `tests/unit/test_cleanup.py`, `tests/unit/test_state_marker.py`

**Interfaces:**
- Consumes: `CommandRunner`, `FirewallBackend`, `TcController`
- Produces:
  - `RuntimeOwnership(schema_version: int, pid: int, interface: str, original_ipv4_forward: int, original_ipv6_iface_forward: int, owned_tc_handle: Optional[str])`
  - `RuntimeStateStore(path: Optional[Path]=None)` default `/run/evillimiter/state.json`: `load() -> Optional[RuntimeOwnership]` (missing -> None; corrupt/unsupported -> rename `state.json.corrupt-<ts>` and None with warning), `save(RuntimeOwnership)` atomic tmp+fsync+replace (dir 0700/file 0600), `clear()`, `is_pid_alive(pid)` injectable for tests
  - `FlushReport(removed_rules, destroyed_sets, qdisc_removed: bool, legacy_qdisc_removed: bool, forwarding_restored: bool, warnings)`
  - `NetworkJanitor(interface, runner, *, firewall=None, tc=None, state_store=None)`:
    - `recover() -> FlushReport`: if marker exists for a different interface, refuse with clear error naming recorded interface; if marker exists for this interface and recorded pid alive -> refuse; dead pid -> restore original IPv4 and per-interface IPv6 forwarding, remove owned v2 firewall rules/sets, delete tc root only if `probe_root()==OWNED`, clear marker. No marker -> do not touch forwarding; report leftover owned artifacts as warnings without deleting (reserved for `--flush`).
    - `flush() -> FlushReport`: explicit cleanup: remove owned v2 rules/sets and owned root `10:` if OWNED; delete legacy root only via `TcController.remove_legacy_root()` when `probe_root()==LEGACY`, never FOREIGN; delete legacy `evillimiter_blocked` rule only after `iptables -C` confirms exact legacy spec, destroy legacy set; restore forwarding only if marker exists and pid not alive; no marker -> forwarding untouched with warning; never flush whole tables/qdiscs.
    - `owned_root_present() -> bool`
  - `CleanupManager` modified: keeps `RuntimeStateStore`; before kernel mutation records original `ip_forward` + per-interface IPv6 forwarding and writes marker atomically; `perform_cleanup()` reentrancy-guarded order: registered single controller shutdown callback → janitor tc root delete only if owned → restore exact IPv4/IPv6 forwarding from marker → clear marker; callback failure still runs later steps; atexit/signal use same method; no duplicate component callbacks.
  - `initialize_cleanup(interface, verbose, state_store=None)` and `register_stop_callback` retained; new `register_shutdown(callback)` preferred; `manual_cleanup` runs same.
  - `NetworkRuntime` (Task 21) wires state store: preflight checks `tc.probe_root()` (`LEGACY` => actionable "run --flush" error, `FOREIGN` => clear error), snapshots forwarding values into marker before start, passes `enable_ipv6_forwarding`/`restore_ipv6_forwarding` hooks to spoofer only when IPv6 MITM is available; missing link-local never enables forwarding; startup calls `janitor.recover()`.

- [ ] **Step 1: Write failing tests**:
  - `RuntimeStateStore`: round-trip fields, dir 0700/file 0600, no temp leftovers, corrupt/unknown schema renamed and `load()` None with warning, clear idempotent; dead/live pid helper.
  - janitor `recover`: marker present + dead pid restores exact forwarding values (`net.ipv4.ip_forward`, `net.ipv6.conf.<iface>.forwarding`), removes owned rules/sets/root, clears marker; marker live pid refuses; marker for different interface refuses naming recorded interface; no marker leaves forwarding untouched and reports warnings without deleting; foreign root untouched.
  - janitor `flush`: removes owned v2 artifacts and root `10:`; deletes `1:` only when `probe_root()==LEGACY`; `1:` with other default/config untouched; legacy `evillimiter_blocked` `-C` then exact `-D` and destroy; no marker warnings no forwarding change; missing tools return clear error no traceback.
  - cleanup order test: controller shutdown callback -> qdisc delete (if owned) -> restore IPv4/IPv6 forwarding -> clear marker; repeated `perform_cleanup` executes once; callback raising still runs later steps; signal handler calls perform_cleanup and exits; marker written before any qdisc/forwarding change.
  - runtime integration test (fakes): spoofer forwarding hooks enable only when `gateway_ipv6`+`local_ipv6` present and marker captured original; stop restores original; legacy root fails preflight with `--flush` hint; FOREIGN fails preflight.
- [ ] **Step 2: Run tests; expected FAIL.**
- [ ] **Step 3: Implement** `state_marker.py`, `janitor.py`, rewrite `cleanup.py` integration; remove unused ConntrackBypassManager enable path (keep disable cleanup tolerant/no-op); update `networking/utils.py` to remove shell-based `flush_network_settings`/`create_qdisc_root`/`delete_qdisc_root` (delegate to janitor/TcController; keep `get_*`, validation, forwarding file ops with snapshot/restore); update `runtime.py` wiring and evillimiter initialization to call `runtime.preflight`, `janitor.recover`/state marker before start, remove direct `create_qdisc_root` (TcController owns root); `--flush` uses janitor.flush.
- [ ] **Step 4: Run tests; expected PASS. Commit** `git add ... && git commit -m "add owned-state janitor and ordered cleanup"`.

---

### Task 23: Integration tests with Linux network namespaces

**Files:**
- Create: `tests/integration/__init__.py`, `tests/integration/netns_harness.py`, `tests/integration/test_netns_scan_block.py`, `tests/integration/test_netns_spoof_cleanup.py`, `tests/integration/README.md`
- Modify: `pytest.ini` marker integration config

**Interfaces:**
- Consumes: runtime/controller/scanner/limiter/spoofer/janitor
- Produces: `NetnsHarness` context manager: creates unique namespaces `evl-<pid>-attacker/gateway/victim` connected via veth, assigns IPv4/IPv6, enables forwarding in attacker, runs commands via host `ip netns exec`; `finally` deletes namespaces; `skip` if not root or `ip`/`tc`/`ipset`/`iptables`/`ip6tables`/`ip netns` unavailable.

- [ ] **Step 1: Write failing integration tests**:
  - `test_arp_scan_discovers_victim`: run `HostScanner` on attacker iface; victim discovered with MAC/IP; no gateway/self.
  - `test_directional_block`: victim can send/receive baseline; block `OUTGOING` only stops victim-originated traffic but download works (use UDP/TCP traffic generator/`ping` directed both ways between victim and gateway/host), then `INCOMING` only, then `BOTH`; `free` restores. Verify ipset set members correspond direction and shared-IP refcount behavior.
  - `test_ipv6_ndp_directional_block`: victim with IPv6 link-local/global + default route via gateway; spoofer installs NDP/RA forwarding; block both directions with ip6tables sets/rules; cleanup restores victim/gateway neighbor entries, sends RA lifetime 0, restores interface IPv6 forwarding and removes owned sets/rules. Missing gateway/local link-local skips NDP with `ipv6_mitm_available=False`.
  - `test_limit_shape_both_directions`: `limit` rate with SHAPE applies tc classes/filters with valid burst; baseline unclassified/attacker traffic still passes through default class `10:30`; traffic rate below/around target sanity; `--profile stealth` creates netem and cleanup removes.
  - `test_spoof_restore_and_cleanup`: after spoofer add + stop, victim and gateway ARP tables point to each other's real MACs; `arp`/`neigh` output verified; IPv4 and per-interface IPv6 forwarding restored; qdisc removed if owned; no v2 rules/sets remain; spoofer idle with zero hosts.
  - `test_ip_change_reapplies_block`: covered unit + integration: victim changes IP (and IPv6 privacy address rotates); blocked again on new IP; old ipset member gone once refcount zero; address TTL prune removes stale rule.
  - `test_flush_after_simulated_crash`: leave owned rules/sets/qdisc plus runtime marker with original forwarding values; call janitor.flush; artifacts removed, marker cleared, forwarding restored; no marker leaves forwarding untouched; legacy `1:` root removed only by flush; foreign root untouched.
- [ ] **Step 2: Run `pytest -q -m integration` as root in netns-capable env; expected FAIL/skip according to environment; document skip messages.**
- [ ] **Step 3: Implement harness and tests with robust teardown even on failure; mark all integration tests. Run in environment where prerequisites exist; if unavailable here, note skipped and root run required.**
- [ ] **Step 4: Commit** `git add ... && git commit -m "add netns integration coverage for scan block spoof cleanup"`.

---

### Task 24: Final verification and docs

**Files:**
- Modify: `README.md`, `QUICK_REFERENCE.md` (or replace stale claims sections), `CHANGELOG` if appropriate
- Create/Update: `docs/superpowers/plans/...` only if verification notes need no code; no stale report rewrites required

**Interfaces:**
- Consumes: all tasks
- Produces: updated user-facing command/flag docs matching spec §8.12, prerequisites (`ipset`/`iptables`/`ip6tables`/`tc`), policy file location, `--flush`, integration test instructions.

- [ ] **Step 1: Run full unit suite:** `pytest -q`; record exact command and exit status.
- [ ] **Step 2: Run integration suite if prerequisites present:** `pytest -q -m integration`; record skips/failures; fix failures through owning task, not new ad-hoc code.
- [ ] **Step 3: Run import/compile smoke:** `python -m compileall -q evillimiter`; check no `shell=True`/`os.popen`/`urlopen`/Scapy `sniff` remain in active modules (`grep -R` recorded).
- [ ] **Step 4: Review plan vs spec §8–§12 for coverage; update README/QUICK_REFERENCE command tables and prerequisites; ensure docs no longer claim dead features (netem was unwired, batch helpers, “zero overhead” unsupported). Commit** `git add ... && git commit -m "document scanning and blocking overhaul"`.

---

## Self-Review Notes

- Spec coverage: all sections §8.1–§8.13 map to Tasks 1–22; verification §10 maps to unit tests across tasks and Task 23; defaults §9 encoded in Tasks 2, 7–11, 15–16, 19–22; CLI §8.12 in Task 21; cleanup §8.13 in Task 22; docs/migration in Task 24.
- Type consistency: `Direction`/`PolicySpec`/`HostAddress` from Task 2 used consistently; `FirewallBackend` membership API from Task 7 consumed by Limiter Task 9; `TcController` API from Task 8 consumed by Limiter Task 9; `HostController.apply_effective` from Task 18 consumed by PolicyManager Task 20; `NetworkRuntime` in Task 21 composes all.
- Review Focus tests: malformed/encapsulated frames in Tasks 3–5, 11–13; partial failures in Tasks 7–9, 20, 22; address changes in Tasks 6, 9–13, 18, 20; dangerous targets in Tasks 2, 6, 15, 20–21; shutdown/flush in Tasks 10, 18, 22–23.
- No task leaves TBD/placeholder implementation; minor internal helper names not fixed in interfaces may follow existing style.

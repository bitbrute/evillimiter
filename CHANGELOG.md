# Changelog

## 2026-12-25 — Scanning & blocking overhaul

### New engine

- **Single packet bus** replaces per-feature sniffers/threads. One capture path feeds scanning, discovery, enrichment and the MAC tracker.
- **Host registry** with lifecycle states (active / stale / gone), per-address TTL, and IP-change binding: a host reconnecting under a new IP keeps its policies.
- **Transactional policy layer** (`PolicyManager`): block/limit as first-class policies with per-direction semantics, instead of ad-hoc iptables/tc edits.
- **tc root moved to handle `10:`** (legacy tool used `1:`) with reserved default class `10:30`; limit classes `10:<id>`.

### New commands (interactive menu)

`scan` now supports `--range --profile --stealth --passive --no-fingerprint --no-ipv6 --duration --max-hosts --no-background --json --no-progress`. `limit`/`block` gain `--duration --persist --profile --quota --schedule`; `free` gains `--upload --download`. New commands: `whitelist add/remove/list`, `group create/delete/add/remove/list`, `monopoly on|off [--exclude]`, `undo`, `audit [--limit]`. `hosts` and `scan` accept `--json`.

### Policies

- Duration (TTL), quota-to-block, and schedule windows on `limit`/`block`; `--persist` stores a MAC-keyed binding restored when the host reappears.
- Whitelist and group definitions always persisted; monopoly session-scoped; precedence: whitelist > quota > manual > persisted > monopoly > none.
- Append-only audit log.

### Crash recovery and cleanup

- Runtime state marker (`/run/evillimiter/state.json`, 0700/0600) records original IPv4/IPv6 forwarding and the owned tc root before any kernel mutation.
- Startup recovery refuses to start against another live session; on a dead session it restores forwarding, removes owned rules/sets/qdisc, and clears the marker.
- `--flush` delegates to `NetworkJanitor`: removes only tool-owned state (incl. legacy `1: htb default 30` root); never touches foreign rules or qdiscs.
- Spoof restore frames are repeated 3 times, 0.6 s apart: the kernel ignores an ARP reply that lands within its neighbour locktime (~0.5 s) of the previous change.

### Tests

- Netns-based integration tests (marked `integration`): block/limit/flush exercised in isolated network namespaces.

### Removed

- Shell-based `create_qdisc_root`/`delete_qdisc_root`/`flush_network_settings` helpers in `networking/utils.py` (dead; TcController/NetworkJanitor own these paths now).

### Requirements

- Linux + root; `tc`, `iptables`, `ipset`, `sysctl` on `PATH`.

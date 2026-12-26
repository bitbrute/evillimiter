# Evil Limiter (v2)

Monitor, analyze, block and limit bandwidth of devices on your local IPv4/IPv6 network. Linux only, root required.

`evillimiter` uses ARP (IPv4) and NDP (IPv6) spoofing for man-in-the-middle position, then `tc` (HTB) and `iptables`/`ipset` to shape or drop traffic. Only use it on networks you are authorized to test.

**Windows version:** [EvilLimiter for Windows](https://github.com/bitbrute/evillimiter-windows).

## What it does

- **Scanning / discovery**: ARP sweep, optional IPv6 neighbor discovery, passive DHCP/mDNS/UPnP observation, optional active fingerprinting. Results merge into a host registry; existing hosts and policies are not freed by a scan.
- **Host identity**: tracks MAC and IP changes. Reconnects with a new IP are detected and bound to the same host. Randomized MACs are marked.
- **Blocking and limiting**: per-direction (upload / download) block or rate limit via tc classes and ipset/iptables marks. Optional duration (TTL), quota (blocks when exceeded), schedule window, and persistence across restarts.
- **Policy store and audit**: whitelist, host groups, monopoly mode, undo, and an append-only audit log.
- **ARP/NDP MITM**: spoofs gateway and targets; restores ARP/NDP tables on stop.
- **Bandwidth monitoring**: live per-host upload/download counters; `analyze` for timed measurements.
- **Cleanup and crash recovery**: a runtime state marker records what the tool changed (IP forwarding values, owned tc root). Startup recovers from a crashed run; `--flush` removes tool-owned state on demand.

## Requirements

- Linux (uses `tc`, `iptables`, `ipset`, `sysctl`, raw sockets)
- Root privileges (`sudo`)
- Python 3.10+
- Binaries on `PATH`: `tc`, `iptables`, `ipset`, `sysctl`

Python packages (`scapy`, `netifaces`, `netaddr`, `terminaltables`, ...) are installed by `setup.py`.

## Installation

```bash
git clone https://github.com/bitbrute/evillimiter.git
cd evillimiter
sudo python3 setup.py install
```

Development install: `python3 -m venv venv && venv/bin/pip install -e .` then run with `sudo venv/bin/evillimiter`.

## Running

```bash
sudo evillimiter                 # interactive menu
sudo evillimiter -i eth0         # pick interface explicitly
sudo evillimiter --flush         # recovery: remove tool-owned state, then exit
```

Gateway, netmask and gateway MAC are resolved automatically; override with `-g`, `-n`, `-m`.

### Command-line flags

| Flag | Meaning |
| ---- | ------- |
| `-i IFACE` | Network interface (auto-resolved if omitted) |
| `-g IP` | Gateway IPv4 address (auto-resolved) |
| `-m MAC` | Gateway MAC address (auto-resolved) |
| `-n MASK` | Netmask (auto-resolved) |
| `-f`, `--flush` | Remove tool-owned iptables/ipset/tc state and forwarding changes recorded by the tool, then exit. Never flushes whole tables or unrelated qdiscs. |
| `--colorless` | Disable colored output |

## Menu commands

Identifiers (`ID`) accept: numeric host ID from `hosts`, IPv4/IPv6 address, MAC, `@group`, or comma-separated lists of these. `all` selects every host.

| Command | Purpose |
| ------- | ------- |
| `scan [--range CIDR\|START-END] [--profile balanced\|stealth\|passive] [--stealth] [--passive] [--no-fingerprint] [--no-ipv6] [--duration SEC] [--max-hosts N] [--no-background] [--json] [--no-progress]` | Discover hosts and merge into registry. |
| `hosts [--force] [--json]` | List hosts: ID, IPv4/IPv6, MAC, name (source), vendor, randomized marker, state, per-direction policy. |
| `limit ID RATE [--upload\|--download] [--duration DUR] [--persist] [--profile shape\|stealth] [--quota SIZE] [--schedule SPEC]` | Rate-limit host(s). `RATE`: `bit`, `kbit`, `mbit`, `gbit` (e.g. `200kbit`). |
| `block ID [--upload\|--download] [--duration DUR] [--persist] [--schedule SPEC]` | Drop traffic. |
| `free ID [--upload\|--download]` | Remove policy. Neither flag = both directions. |
| `add IP [--mac MAC] [--name NAME]` | Add a host manually. Locally invalid addresses are rejected. |
| `monitor [--interval MS]` | Live bandwidth view. Default 500 ms. |
| `analyze ID [--duration SEC]` | Measure traffic without limiting. Default 30 s. |
| `whitelist add\|remove MAC\|IP`, `whitelist list` | Protected hosts. Persisted. |
| `group create\|delete NAME`, `group add\|remove NAME IDS`, `group list` | Named host sets, usable as `@NAME`. Persisted. |
| `monopoly on [--exclude IDS]` / `monopoly off` | Block all hosts except excluded ones. Session-scoped. |
| `undo` | Revert the last policy change. |
| `audit [--limit N]` | Show recent policy audit entries (default 50). |
| `watch`, `watch add ID`, `watch remove ID` | Host reconnect watchlist. |
| `clear`, `help` / `?`, `quit` / `exit` | Utility. |

`--json` is accepted by `scan` and `hosts` and prints machine-readable output (`schema_version: 1`). Progress output is suppressed with `--json`.

### Flag rules

- `--duration`: `scan` takes seconds (passive window). `limit`/`block` take `Ns`, `Nm`, `Nh`, `Nd` (e.g. `30m`). `analyze` takes integer seconds.
- `--quota`: `<number><B|KB|MB|GB>` (decimal units, whole bytes), e.g. `500MB`. When the host exceeds it in that direction, traffic is blocked.
- `--schedule`: `<days> <HH:MM>-<HH:MM>`, days `mon..sun` with commas/ranges, e.g. `mon-fri 09:00-17:00`. Outside the window the policy is inactive.
- `--persist`: store the policy in the state file and restore it when the host reappears. Without it, the policy lives only for the session.
- `--profile`: for `limit` only. `shape` (default) uses tc rate limiting; `stealth` adds netem delay/loss.
- Conflicting scan profile flags (e.g. `--stealth --passive`) are rejected.

### Scan profiles

| Profile | Behavior |
| ------- | -------- |
| `balanced` (default) | ARP sweep with ~5 ms pacing (jittered), passive observation, active fingerprint. |
| `stealth` | 15–60 ms jittered pacing. No active fetch or multicast probes. `--no-fingerprint` also skips active fingerprint. |
| `passive` | Sends nothing. Listens for DHCP/mDNS/UPnP for `--duration` (default 5 s). |

### Policy precedence (highest first)

1. Whitelist (never policed)
2. Quota exceeded (block)
3. Manual `limit`/`block` for the host
4. Persisted binding (`--persist`), subject to TTL and schedule
5. Monopoly (block, unless excluded)
6. None

Gateway and attacker hosts cannot be policed.

## State, policy files and permissions

| Path | Contents | Mode |
| ---- | -------- | ---- |
| `/run/evillimiter/state.json` | Runtime marker: PID, interface, original IPv4/IPv6 forwarding, owned tc root. Written before kernel changes; removed on clean shutdown. | dir `0700`, file `0600` |
| `$XDG_STATE_HOME/evillimiter/` (default `~/.local/state/evillimiter/`) | `policy.json` (bindings, groups, whitelist), `audit.jsonl` (append-only) | dir `0700`, files `0600` |

No secrets are stored in these files.

## Crash recovery

- On startup, if a marker exists for another running PID, the tool refuses to start and names the recorded interface.
- If the marker's PID is dead, forwarding values are restored, owned rules/sets and owned tc root are removed, and the marker is deleted.
- Without a marker, forwarding is never changed automatically. Leftover owned rules are reported.
- A legacy tc root (`1: htb default 30`, pre-v2) fails startup with `run evillimiter --flush`. It is removed only by `--flush`.
- Foreign tc roots are never touched.

## Restrictions

- IPv4 MITM and IPv6 NDP MITM require the relevant addresses on the interface; IPv6 can be disabled with `--no-ipv6`.
- Linux only.

## Disclaimer

[Evil Limiter](https://github.com/bitbrute/evillimiter) is provided "as is" and "with all faults". Use it only on networks you own or are authorized to test. You are responsible for compliance with local law and for the state of your equipment. No warranty is given.

## License

Copyright (c) 2019 by [bitbrute](https://github.com/bitbrute). Some rights reserved.<br>
Licensed under the MIT License, see [LICENSE](LICENSE).

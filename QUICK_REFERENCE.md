# Evil Limiter v2 — Quick Reference

Run as root on Linux: `sudo evillimiter` (or `sudo venv/bin/evillimiter` in a dev install). Commands run at the interactive menu.

Target IDs: numeric ID from `hosts`, IP, MAC, `@group`, or comma lists; `all` = every host.

## Startup flags

| Flag | Meaning |
| ---- | ------- |
| `-i IFACE` `-g IP` `-m MAC` `-n MASK` | Force interface / gateway IP / gateway MAC / netmask (auto-resolved otherwise) |
| `--flush` | Remove tool-owned state (iptables/ipset/tc + recorded forwarding) and exit |
| `--colorless` | No ANSI colors |

## Scan

```
scan                                    # balanced profile, whole subnet
scan --range 192.168.1.1-192.168.1.40
scan --range 192.168.1.0/24
scan --stealth                          # 15-60s jitter, no active probes
scan --passive --duration 30            # sniff only, 30 s
scan --no-ipv6 --max-hosts 64
scan --json                           # machine-readable output, no progress
```

Profiles: `balanced` (default), `stealth`, `passive` (also via `--stealth`/`--passive`).

## Hosts

```
hosts                                  # ID, IPs, MAC, name, state, per-direction policy
hosts --force                          # print table even if it overflows terminal
hosts --json
```

## Block / Limit / Free

```
block 4                                 # drop upload+download for host 4
block 4 --upload                        # drop only outgoing
block @guests --duration 2h --persist   # TTL + stored across restarts
block 192.168.1.50 --schedule "mon-fri 09:00-17:00"

limit 4 200kbit                         # shape both directions at 200 kbit
limit all 1mbit --download              # download only
limit 4 512kbit --quota 500MB           # block once 500 MB used (direction of the limit)
limit @guests 1mbit --profile stealth   # adds netem delay/loss

free 4                                  # clear both directions
free 4 --upload                         # clear only upload
```

Rate units: `bit`, `kbit`, `mbit`, `gbit` (e.g. `200kbit`, `1.5mbit`).
`--duration` formats: `30s`, `5m`, `2h`, `1d`.
`--quota`: whole bytes with `B|KB|MB|GB` (decimal).
`--schedule`: `mon-fri 09:00-17:00`, `sat,sun 00:00-23:59`.
Limit profiles: `shape` (default, tc only) or `stealth` (tc + netem).

## Quota example

```
limit 4 1mbit --quota 2GB --duration 1d --persist
```
Host is shaped at 1 Mbit up to 2 GB; once the 2 GB cap is exceeded in that direction, traffic is blocked. TTL ends it after 24 h.

## Schedule example

```
limit @kids 512kbit --schedule "mon-fri 16:00-23:00"
```
Limit active only Mon–Fri 16:00–23:00; outside the window, hosts are unpoliced.

## Whitelist / Monopoly

```
whitelist add 192.168.1.10              # protect host (by MAC or IP)
whitelist add aa:bb:cc:dd:ee:ff
whitelist remove aa:bb:cc:dd:ee:ff
whitelist list

monopoly on                             # block every non-excluded host
monopoly on --exclude @staff            # block all except group "staff"
monopoly off
```

Whitelist and group definitions are always persisted; monopoly is session-only.

## Groups

```
group create staff
group add staff 1,2,192.168.1.30
group remove staff @staff
group list
group delete staff
```

Then use `@staff` as a target anywhere.

## Monitor / Analyze

```
monitor                                 # live bandwidth, refresh 500 ms
monitor --interval 1000
analyze 4,5 --duration 60               # measure for 60 s without limiting
```

## Undo / Audit

```
undo                                   # revert the last policy change
undo                                   # "nothing to undo" if none
audit                                  # last 50 audit entries
audit --limit 20
```

## Add / Watch

```
add 192.168.1.24
add 192.168.1.50 --mac 1c:fc:bc:2d:a6:37 --name "phone"

watch add 6,7,8                        # watch for IP reconnects
watch remove 6
watch
```

## Recovery / Flush

```
sudo evillimiter --flush
```

Removes only tool-owned state: owned iptables/ipset rules, owned tc root (`10:`), and the IPv4/IPv6 forwarding values recorded at startup. Legacy pre-v2 root `1: htb default 30` is also recognized and removed. Unrelated rules and qdiscs are never touched. Use it after a crash, or when startup reports a leftover marker.

## --json usage

```
scan --json | jq '.hosts[] | {ip: .ipv4, mac: .mac}'
hosts --json
```

Output is a single JSON document (`schema_version: 1`). Progress is suppressed; no TTY needed.

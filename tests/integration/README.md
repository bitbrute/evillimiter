# Integration tests (Linux network namespaces)

`tests/integration/` exercises the real kernel: a `NetnsHarness` builds three
namespaces (`evl-<pid>-{attacker,gateway,victim}`) wired through veth pairs on
a bridge inside the attacker namespace, with IPv4 + IPv6 (link-local + global)
routing and `ip_forward` on. Every kernel command goes through
`ip netns exec <ns> <argv>` (argv lists via `CommandRunner`, no shell).

Tests:

- `test_netns_scan_block.py`
  - `test_arp_scan_discovers_victim` - active `HostScanner` sweep finds the
    victim, never the gateway/self IPs
  - `test_directional_block` - `Limiter` block OUTGOING / INCOMING / BOTH via
    one-way UDP probes; per-direction ipset membership + shared-IP refcount;
    `clear` restores
  - `test_ipv6_ndp_directional_block` - NDP/RA path: v6 sets both directions,
    IPv6 forwarding enabled for MITM, RA-lifetime-0 teardown, missing
    link-local => `ipv6_mitm_available() is False`
  - `test_limit_shape_both_directions` - tc root 10: + default class 10:30,
    SHAPE and STEALTH (netem) classes with valid bursts, unclassified traffic
    keeps flowing, `cleanup_owned` removes everything
  - `test_ip_change_reapplies_block` - victim renumbers v4 + rotates v6;
    `refresh_addresses` moves members, old members vanish at refcount 0; TTL
    prune drops stale rules
- `test_netns_spoof_cleanup.py`
  - `test_spoof_restore_and_cleanup` - after `spoofer.add` + `stop`, neigh
    tables point at real MACs, forwarding restored, spoofer idle, no v2
    rules/sets/qdisc left
  - `test_flush_after_simulated_crash` - owned rules/sets/qdisc + marker left
    behind: `janitor.flush` removes artifacts, restores forwarding, clears the
    marker; no marker => forwarding untouched; legacy `1:` root removed only by
    flush; foreign root untouched

## Running

Requires root and a netns-capable kernel. `pytest.ini` adds
`addopts = -m "not integration"`, so the default run is root-free; select the
suite explicitly:

```
sudo /path/to/evl-venv/bin/pytest -m integration -rs
# or, from an already-root shell:
/path/to/evl-venv/bin/pytest -m integration -rs
```

### Prerequisites

- root (or `sudo`)
- `ip` with netns support (`ip netns list` works, `/var/run/netns` writable)
- `tc`, `ipset`, `iptables`, `ip6tables` on PATH
- IPv6 enabled in the kernel (link-local + RA for the NDP tests)

### Skip behavior

When any prerequisite is missing, each test emits a clean skip with a readable
message (from `netns_harness.skip_reason()`), e.g.

```
SKIPPED [1] tests/integration/test_netns_scan_block.py:99:
    integration tests need root (run with sudo); euid is not 0
SKIPPED [1] ... 'ip netns' unavailable: ...
SKIPPED [1] ... integration tests need missing tools: tc, ipset
```

On this host (non-root, uid 1000) the whole suite skips as above; run it as
root in a netns-capable environment to actually exercise the tests.

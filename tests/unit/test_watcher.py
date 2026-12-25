import inspect

import pytest

from evillimiter.networking import watch
from evillimiter.networking.app_parsers import DnsMessage, DnsQuestion
from evillimiter.networking.host import Host, HostObservation, HostState
from evillimiter.networking.host_registry import HostRegistry
from evillimiter.networking.packet_bus import LinkDirection, PacketFrame, PacketKind
from evillimiter.networking.packet_parser import EthernetFrame, IPv4Packet, UDPDatagram
from evillimiter.networking.policy_model import HostAddress
from evillimiter.networking.watch import HostWatcher, WatchLogEntry

GW_MAC = "aa:bb:cc:00:00:01"
HOST_MAC = "aa:bb:cc:00:00:10"
OTHER_MAC = "aa:bb:cc:00:00:20"


class FakeSub:
    def __init__(self, kind, callback, interval=None):
        self.kind = kind
        self.callback = callback
        self.interval = interval
        self.cancelled = False

    def cancel(self):
        self.cancelled = True


class FakeBus:
    def __init__(self):
        self.frame_subs = []
        self.timers = []

    def subscribe(self, kind, callback):
        sub = FakeSub(kind, callback)
        self.frame_subs.append(sub)
        return sub

    def add_timer(self, interval, callback):
        sub = FakeSub(None, callback, interval)
        self.timers.append(sub)
        return sub

    def emit(self, frame, kind=PacketKind.DNS):
        for sub in list(self.frame_subs):
            if sub.kind is kind and not sub.cancelled:
                sub.callback(frame)

    def tick(self):
        for sub in list(self.timers):
            if not sub.cancelled:
                sub.callback()


def settle(watcher):
    """Wait for the watcher's probe worker (if any) to finish."""
    thread = watcher._probe_thread
    if thread is not None:
        thread.join(timeout=2.0)


class FakeScanner:
    """Only ``probe_host`` exists; any other scanner call (e.g. a sweep) raises."""

    def __init__(self, answer=True):
        self.answer = answer
        self.probes = []

    def probe_host(self, host, timeout=1.0):
        self.probes.append(host.mac)
        return self.answer

    def __getattr__(self, name):
        raise AssertionError(f"watcher must not call scanner.{name}")


class Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def dns_frame(src_mac, src_ip, domain, *, dns="query"):
    message = None
    if dns == "query":
        message = DnsMessage(
            txid=1,
            is_response=False,
            questions=(DnsQuestion(domain + ".", 1, 1),),
            answers=(),
        )
    elif dns == "empty":
        message = DnsMessage(txid=1, is_response=False, questions=(), answers=())
    return PacketFrame(
        timestamp=1.0,
        interface="eth0",
        direction=LinkDirection.FROM_LOCAL,
        wire_len=80,
        ethernet=EthernetFrame(src_mac, GW_MAC, 0x0800, (), b"", 80),
        ipv4=IPv4Packet(src_ip, "192.168.1.1", 17, 64, 80, 20, b"", 0, 0),
        udp=UDPDatagram(40000, 53, b""),
        dns=message,
    )


@pytest.fixture
def env():
    clock = Clock(0.0)
    bus = FakeBus()
    registry = HostRegistry(clock=lambda: clock.now)
    scanner = FakeScanner()
    return clock, bus, registry, scanner


def observe(registry, mac, ips, at=0.0):
    addresses = tuple(HostAddress(4, ip) for ip in ips)
    return registry.observe(HostObservation(mac, addresses, observed_at=at)).host


def make_watcher(env, **kwargs):
    clock, bus, registry, scanner = env
    return HostWatcher(bus, registry, scanner, clock=clock, **kwargs)


# -- DNS logging -------------------------------------------------------------


def test_dns_query_from_watched_host_appends_entry(env):
    clock, bus, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()
    clock.now = 7.0

    bus.emit(dns_frame(HOST_MAC, "192.168.1.50", "r1.googlevideo.com"))

    entry = watcher.log_snapshot()[-1]
    assert isinstance(entry, WatchLogEntry)
    assert entry.host_mac == HOST_MAC
    assert entry.domain == "r1.googlevideo.com"
    assert entry.activity == "Streaming"
    assert entry.source_ip == "192.168.1.50"
    assert entry.timestamp == 7.0
    assert watcher.log_list == list(watcher.log_snapshot())


def test_dns_from_unwatched_host_is_ignored(env):
    _, bus, registry, _ = env
    observe(registry, OTHER_MAC, ["192.168.1.60"])
    watcher = make_watcher(env)
    watcher.start()

    bus.emit(dns_frame(OTHER_MAC, "192.168.1.60", "discord.com"))

    assert watcher.log_snapshot() == ()


def test_malformed_or_empty_dns_is_ignored(env):
    _, bus, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()

    bus.emit(dns_frame(HOST_MAC, "192.168.1.50", "x", dns=None))
    bus.emit(dns_frame(HOST_MAC, "192.168.1.50", "x", dns="empty"))

    assert watcher.log_snapshot() == ()


def test_log_bounded_by_log_limit_dropping_oldest(env):
    _, bus, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env, log_limit=3)
    watcher.add(host)
    watcher.start()

    for index in range(5):
        bus.emit(dns_frame(HOST_MAC, "192.168.1.50", f"site{index}.example"))

    domains = [entry.domain for entry in watcher.log_snapshot()]
    assert domains == ["site2.example", "site3.example", "site4.example"]


# -- reconnection ------------------------------------------------------------


def test_reconnect_via_registry_records_old_then_new(env):
    _, _, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    calls = []
    watcher = make_watcher(
        env, on_reconnect=lambda h, old, new: calls.append((h.mac, old, new))
    )
    watcher.add(host)
    watcher.start()

    observe(registry, HOST_MAC, ["192.168.1.99"], at=1.0)

    assert calls == [(HOST_MAC, "192.168.1.50", "192.168.1.99")]
    entry = watcher.log_snapshot()[-1]
    assert entry.domain == "192.168.1.50 -> 192.168.1.99"
    assert entry.source_ip == "192.168.1.99"


def test_unwatched_host_reconnect_records_nothing(env):
    _, _, registry, _ = env
    observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.start()

    observe(registry, HOST_MAC, ["192.168.1.99"], at=1.0)

    assert watcher.log_snapshot() == ()


def test_record_reconnection_keeps_old_and_new_in_order(env):
    _, _, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)

    watcher.record_reconnection(host, "192.168.1.50", "192.168.1.99")

    entry = watcher.log_snapshot()[-1]
    assert entry.host_mac == HOST_MAC
    assert entry.domain == "192.168.1.50 -> 192.168.1.99"
    assert entry.source_ip == "192.168.1.99"


# -- targeted probing --------------------------------------------------------


def test_probe_timer_only_targets_watched_stale_ghost(env):
    clock, bus, registry, scanner = env
    watched = observe(registry, HOST_MAC, ["192.168.1.50"])
    stale = observe(registry, OTHER_MAC, ["192.168.1.60"])
    stale.state = HostState.STALE
    ghost = observe(registry, "aa:bb:cc:00:00:30", ["192.168.1.70"])
    registry.mark_gone(ghost.mac)
    idle = observe(registry, "aa:bb:cc:00:00:40", ["192.168.1.80"])

    watcher = make_watcher(env)
    watcher.add(watched)
    watcher.start()
    bus.tick()
    settle(watcher)

    assert sorted(scanner.probes) == sorted([HOST_MAC, OTHER_MAC, ghost.mac])
    assert idle.mac not in scanner.probes


def test_probe_backoff_5_10_30_capped_at_30(env):
    clock, bus, registry, scanner = env
    scanner.answer = False
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()

    probed_at = []
    for second in range(0, 90):
        clock.now = float(second)
        before = len(scanner.probes)
        bus.tick()
        settle(watcher)
        if len(scanner.probes) > before:
            probed_at.append(second)

    assert probed_at == [0, 5, 15, 45, 75]


def test_probe_success_resets_backoff(env):
    clock, bus, registry, scanner = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()

    scanner.answer = False
    clock.now = 0.0
    bus.tick()
    settle(watcher)  # fail -> next due at 5
    clock.now = 5.0
    bus.tick()
    settle(watcher)  # fail -> next due at 15
    scanner.answer = True
    clock.now = 15.0
    bus.tick()
    settle(watcher)  # success -> next due at 20
    scanner.answer = False
    clock.now = 20.0
    before = len(scanner.probes)
    bus.tick()
    settle(watcher)

    assert len(scanner.probes) == before + 1


def test_no_full_subnet_sweep_is_ever_requested(env):
    clock, bus, registry, scanner = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()
    for second in range(3):
        clock.now = float(second)
        bus.tick()
        settle(watcher)
        bus.emit(dns_frame(HOST_MAC, "192.168.1.50", "example.com"))
    # FakeScanner raises on anything except probe_host, so reaching here proves it.
    assert scanner.probes


# -- lifecycle ---------------------------------------------------------------


def test_stop_unsubscribes_everything_and_is_idempotent(env):
    _, bus, registry, _ = env
    host = observe(registry, HOST_MAC, ["192.168.1.50"])
    watcher = make_watcher(env)
    watcher.add(host)
    watcher.start()

    watcher.stop()
    watcher.stop()

    assert bus.frame_subs and all(sub.cancelled for sub in bus.frame_subs)
    assert bus.timers and all(sub.cancelled for sub in bus.timers)
    assert not any(sub.active for sub in registry._listeners)

    bus.emit(dns_frame(HOST_MAC, "192.168.1.50", "example.com"))
    assert watcher.log_snapshot() == ()


def test_stop_before_start_is_safe(env):
    watcher = make_watcher(env)
    watcher.stop()
    watcher.stop()


def test_module_does_not_import_scapy():
    source = inspect.getsource(watch)
    assert "scapy" not in source
    assert not hasattr(watch, "sniff")


def test_stop_mid_batch_skips_remaining_probes(env):
    clock, bus, registry, scanner = env
    hosts = [
        observe(registry, f"aa:bb:cc:00:01:{index:02x}", [f"192.168.1.{100 + index}"])
        for index in range(3)
    ]
    watcher = make_watcher(env)
    for host in hosts:
        watcher.add(host)
    watcher.start()

    class StopOnFirstProbe(FakeScanner):
        def probe_host(self, host, timeout=1.0):
            self.probes.append(host.mac)
            watcher.stop()  # stop lands while the batch is still in flight
            return False

    watcher._scanner = StopOnFirstProbe()
    bus.tick()
    settle(watcher)

    assert len(watcher._scanner.probes) == 1

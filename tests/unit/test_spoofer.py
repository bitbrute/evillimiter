from evillimiter.networking.app_parsers import parse_ndp
from evillimiter.networking.host import Host, HostAddress
from evillimiter.networking.raw_socket_utils import parse_arp_reply
from evillimiter.networking.spoof import ARPSpoofer, SpooferStatus

LOCAL = "02:00:00:00:00:aa"
GW_MAC = "02:00:00:00:00:01"
VICTIM_MAC = "02:00:00:00:00:10"
GW_IP = "192.168.1.1"
VICTIM_IP = "192.168.1.10"
GW_LL = "fe80::1"
LOCAL_LL = "fe80::aa"
VICTIM_LL = "fe80::10"
VICTIM_GUA = "2001:db8::10"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeSender:
    """Records frames; can fail per-frame or be closed."""

    def __init__(self):
        self.frames = []
        self.closed = False
        self.fail = None  # callable(frame) -> Exception | None

    def __call__(self, frame):
        if self.closed:
            raise RuntimeError("send after close")
        if self.fail is not None:
            exc = self.fail(frame)
            if exc is not None:
                raise exc
        self.frames.append(frame)

    def close(self):
        self.closed = True


class FakeSocket:
    def __init__(self, sender):
        self.sender = sender
        self.created = 0

    def send(self, frame):
        self.sender(frame)

    def close(self):
        self.sender.close()


def make_host(ipv4=VICTIM_IP, ipv6=(), mac=VICTIM_MAC):
    addresses = []
    if ipv4:
        addresses.append(HostAddress(4, ipv4))
    addresses += [HostAddress(6, a) for a in ipv6]
    return Host(mac, addresses)


def make_spoofer(sender=None, clock=None, ipv6=True, **kwargs):
    sender = sender or FakeSender()
    kwargs.setdefault("packet_sender", sender)
    spoofer = ARPSpoofer(
        "eth0",
        GW_IP,
        GW_MAC,
        local_mac=LOCAL,
        gateway_ipv6=GW_LL if ipv6 else None,
        local_ipv6=LOCAL_LL if ipv6 else None,
        clock=clock or FakeClock(),
        **kwargs,
    )
    return spoofer, sender


def arp_of(frame):
    return parse_arp_reply(frame)


def eth_src(frame):
    return ":".join(f"{b:02x}" for b in frame[6:12])


def ndp_of(frame):
    return parse_ndp(frame)


def test_add_ipv4_poisons_both_directions():
    spoofer, sender = make_spoofer(ipv6=False)
    spoofer.start()
    try:
        host = make_host()
        spoofer.add(host)
        victim_frame, gw_frame = sender.frames[0], sender.frames[1]

        to_victim = arp_of(victim_frame)
        assert to_victim.operation == 2
        assert to_victim.sender_ip == GW_IP
        assert to_victim.sender_mac == LOCAL
        assert to_victim.target_ip == VICTIM_IP
        assert eth_src(victim_frame) == LOCAL

        to_gw = arp_of(gw_frame)
        assert to_gw.sender_ip == VICTIM_IP
        assert to_gw.sender_mac == LOCAL
        assert to_gw.target_ip == GW_IP
        assert eth_src(gw_frame) == LOCAL
        assert host.spoofed is True
    finally:
        spoofer.stop()


def test_add_ipv6_emits_na_ra_and_enables_forwarding_once():
    enabled = []
    spoofer, sender = make_spoofer(
        enable_ipv6_forwarding=lambda: enabled.append(1)
    )
    spoofer.start()
    try:
        host = make_host(ipv6=(VICTIM_LL, VICTIM_GUA))
        spoofer.add(host)
        ndp = [ndp_of(f) for f in sender.frames]
        ndp = [n for n in ndp if n is not None]

        na_to_victim = [
            n for n in ndp if n.kind == "na" and n.target_ip == GW_LL and n.src_ip == GW_LL
        ]
        assert na_to_victim, "expected NA mapping gateway link-local to attacker"
        assert all(n.src_mac == LOCAL for n in na_to_victim)

        na_to_gw = [
            n for n in ndp if n.kind == "na" and n.src_ip == VICTIM_LL and n.target_ip == VICTIM_LL
        ]
        assert na_to_gw and all(n.src_mac == LOCAL for n in na_to_gw)
        assert any(n.src_ip == VICTIM_GUA for n in ndp if n.kind == "na")

        ra = [n for n in ndp if n.kind == "ra"]
        assert ra and all(n.router_lifetime == 1800 for n in ra)
        assert all(n.src_ip == LOCAL_LL and n.src_mac == LOCAL for n in ra)

        spoofer.add(make_host("192.168.1.11", ipv6=("fe80::11",), mac="02:00:00:00:00:11"))
        assert len(enabled) == 1
        assert spoofer.status().ipv6_mitm_available is True
    finally:
        spoofer.stop()


def test_ipv6_missing_config_sends_no_ndp_and_no_forwarding():
    enabled = []
    spoofer, sender = make_spoofer(
        ipv6=False, enable_ipv6_forwarding=lambda: enabled.append(1)
    )
    spoofer.start()
    try:
        spoofer.add(make_host(ipv6=(VICTIM_LL,)))
        assert all(ndp_of(f) is None for f in sender.frames)
        assert enabled == []
        assert spoofer.status().ipv6_mitm_available is False
    finally:
        spoofer.stop()


def test_stop_restores_before_socket_close_and_calls_restore_hook():
    restored = []
    sender = FakeSender()
    spoofer, _ = make_spoofer(
        sender=sender,
        enable_ipv6_forwarding=lambda: None,
        restore_ipv6_forwarding=lambda: restored.append(sender.closed),
    )
    spoofer.start()
    spoofer.add(make_host(ipv6=(VICTIM_LL,)))
    before = len(sender.frames)
    spoofer.stop()

    restore = sender.frames[before:]
    assert restore, "stop must emit restore frames"
    arps = [arp_of(f) for f in restore]
    arps = [a for a in arps if a is not None]
    assert any(a.sender_ip == GW_IP and a.sender_mac == GW_MAC for a in arps)
    assert any(a.sender_ip == VICTIM_IP and a.sender_mac == VICTIM_MAC for a in arps)
    ndp = [ndp_of(f) for f in restore]
    assert any(n and n.kind == "na" and n.src_mac == GW_MAC for n in ndp)
    assert any(n and n.kind == "ra" and n.router_lifetime == 0 for n in ndp)
    assert restored == [False], "restore hook must run before socket close"
    assert spoofer.status() == SpooferStatus(
        running=False,
        hosts=0,
        interface_failures=0,
        host_failures={},
        ipv6_mitm_available=True,
    )


def test_stop_is_idempotent():
    spoofer, _ = make_spoofer()
    spoofer.start()
    spoofer.stop()
    spoofer.stop()
    assert spoofer.status().running is False


def test_remove_last_ipv6_host_restores_and_keeps_running():
    restored = []
    spoofer, sender = make_spoofer(
        enable_ipv6_forwarding=lambda: None,
        restore_ipv6_forwarding=lambda: restored.append(1),
    )
    spoofer.start()
    try:
        host = make_host(ipv6=(VICTIM_LL,))
        spoofer.add(host)
        before = len(sender.frames)
        spoofer.remove(host)
        restore = [ndp_of(f) for f in sender.frames[before:]]
        assert any(n and n.kind == "ra" and n.router_lifetime == 0 for n in restore)
        assert restored == [1]
        status = spoofer.status()
        assert status.running is True
        assert status.hosts == 0
    finally:
        spoofer.stop()


def test_update_host_restores_old_mapping_and_poisons_new_addresses():
    spoofer, sender = make_spoofer()
    spoofer.start()
    try:
        host = make_host(ipv4="192.168.1.10", ipv6=(VICTIM_LL,))
        spoofer.add(host)
        before = len(sender.frames)

        host._addresses = (HostAddress(4, "192.168.1.20"), HostAddress(6, VICTIM_LL))
        spoofer.update_host(host, old_primary_ip="192.168.1.10", old_ipv6_addresses=())

        frames = sender.frames[before:]
        arps = [arp_of(f) for f in frames]
        arps = [a for a in arps if a is not None]
        old_restore = [a for a in arps if a.sender_ip == "192.168.1.10"]
        assert old_restore and all(a.sender_mac == VICTIM_MAC for a in old_restore)
        assert any(a.sender_ip == "192.168.1.20" and a.sender_mac == LOCAL for a in arps)
        assert spoofer.status().hosts == 1
        assert host.spoofed is True
    finally:
        spoofer.stop()


def test_remove_without_restore_sends_nothing():
    spoofer, sender = make_spoofer(ipv6=False)
    spoofer.start()
    try:
        host = make_host()
        spoofer.add(host)
        before = len(sender.frames)
        spoofer.remove(host, restore=False)
        assert sender.frames[before:] == []
        assert host.spoofed is False
    finally:
        spoofer.stop()


def test_remove_with_restore_restores_both_sides():
    spoofer, sender = make_spoofer(ipv6=False)
    spoofer.start()
    try:
        host = make_host()
        spoofer.add(host)
        before = len(sender.frames)
        spoofer.remove(host, restore=True)
        arps = [arp_of(f) for f in sender.frames[before:]]
        arps = [a for a in arps if a is not None]
        to_victim = [a for a in arps if a.target_ip == VICTIM_IP and a.sender_ip == GW_IP]
        to_gw = [a for a in arps if a.target_ip == GW_IP and a.sender_ip == VICTIM_IP]
        assert to_victim and all(a.sender_mac == GW_MAC for a in to_victim)
        assert to_gw and all(a.sender_mac == VICTIM_MAC for a in to_gw)
        assert len(to_victim) >= 3 and len(to_gw) >= 3
    finally:
        spoofer.stop()


def test_per_host_failure_does_not_block_other_hosts():
    other_mac = "02:00:00:00:00:11"
    other_ip = "192.168.1.11"

    def fail(frame):
        arp = arp_of(frame)
        if arp is not None and arp.target_ip == VICTIM_IP:
            return ValueError("boom")
        return None

    sender = FakeSender()
    sender.fail = fail
    spoofer, _ = make_spoofer(sender=sender, ipv6=False)
    spoofer.start()
    try:
        spoofer.add(make_host())
        spoofer.add(make_host(ipv4=other_ip, mac=other_mac))
        received = [arp_of(f) for f in sender.frames]
        assert any(a is not None and a.target_ip == other_ip for a in received)
        status = spoofer.status()
        assert status.host_failures.get(VICTIM_MAC, 0) >= 1
        assert status.interface_failures == 0
    finally:
        spoofer.stop()


def test_five_socket_errors_invoke_interface_failure_once():
    calls = []
    sender = FakeSender()
    sender.fail = lambda frame: OSError(100, "network down")
    spoofer, _ = make_spoofer(
        sender=sender,
        ipv6=False,
        on_interface_failure=lambda: calls.append(1),
    )
    spoofer.start()
    try:
        for index in range(3):
            spoofer.add(make_host(ipv4=f"192.168.1.{30 + index}", mac=f"02:00:00:00:01:{index:02x}"))
        spoofer.remove(make_host(ipv4="192.168.1.30", mac="02:00:00:00:01:00"), restore=True)
        assert calls == [1]
        assert spoofer.status().interface_failures == 1
    finally:
        spoofer.stop()


def test_idle_start_add_remove_keeps_socket_and_no_pinning():
    created = []

    def factory(iface):
        sender = FakeSender()
        created.append(sender)
        return FakeSocket(sender)

    spoofer, _ = make_spoofer(packet_sender=None, socket_factory=factory, ipv6=False)
    spoofer.start()
    try:
        assert spoofer.status().running is True
        host = make_host()
        spoofer.add(host)
        spoofer.remove(host)
        assert spoofer.status().running is True
        assert len(created) == 1
        assert not hasattr(spoofer, "_pin_to_ecores")
    finally:
        spoofer.stop()
    assert len(created) == 1
    assert created[0].closed is True


def test_add_ignores_gateway_and_self():
    spoofer, sender = make_spoofer(ipv6=False)
    spoofer.start()
    try:
        spoofer.add(make_host(ipv4=GW_IP, mac=GW_MAC))
        spoofer.add(make_host(mac=LOCAL))
        assert sender.frames == []
        assert spoofer.status().hosts == 0
    finally:
        spoofer.stop()

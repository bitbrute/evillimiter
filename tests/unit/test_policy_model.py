import os
import time
from datetime import datetime, timezone

import pytest

from evillimiter.networking.policy_model import (
    Direction,
    HostAddress,
    LimitProfile,
    PolicyKind,
    PolicySpec,
    ScheduleWindow,
    parse_duration,
    parse_quota,
    parse_schedule,
)
from evillimiter.networking.utils import BitRate


@pytest.fixture
def utc_timezone():
    old_tz = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    time.tzset()
    try:
        yield
    finally:
        if old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old_tz
        time.tzset()


def _utc_ts(year, month, day, hour, minute):
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp()


# Direction


def test_direction_values_are_int_flags():
    assert Direction.NONE == 0
    assert Direction.OUTGOING == 1
    assert Direction.INCOMING == 2
    assert Direction.BOTH == 3
    assert Direction.OUTGOING | Direction.INCOMING is Direction.BOTH
    assert Direction.BOTH & Direction.OUTGOING == Direction.OUTGOING
    assert isinstance(Direction.OUTGOING, int)


def test_direction_pretty_direction():
    assert Direction.pretty_direction(Direction.NONE) == "-"
    assert Direction.pretty_direction(Direction.OUTGOING) == "upload"
    assert Direction.pretty_direction(Direction.INCOMING) == "download"
    assert Direction.pretty_direction(Direction.BOTH) == "upload / download"


# Policy enums


def test_policy_kind_and_limit_profile_members():
    assert {member.name for member in PolicyKind} == {"NONE", "BLOCK", "LIMIT"}
    assert {member.name for member in LimitProfile} == {"SHAPE", "STEALTH"}


# HostAddress


def test_host_address_accepts_canonical_ipv4_and_ipv6():
    v4 = HostAddress(4, "192.168.1.10")
    v6 = HostAddress(6, "2001:db8::1")

    assert v4.family == 4
    assert v4.address == "192.168.1.10"
    assert v6.family == 6
    assert v6.address == "2001:db8::1"
    assert v4 == HostAddress(4, "192.168.1.10")
    assert hash(v4) == hash(HostAddress(4, "192.168.1.10"))


@pytest.mark.parametrize("family", [0, 1, 5, 7, "4", None])
def test_host_address_rejects_invalid_family(family):
    with pytest.raises(ValueError):
        HostAddress(family, "192.168.1.1")


@pytest.mark.parametrize(
    ("family", "address"),
    [
        (4, "2001:db8::1"),
        (6, "192.168.1.1"),
        (4, "192.168.001.1"),
        (4, " 192.168.1.1"),
        (4, "192.168.1.1 "),
        (4, "not-an-address"),
        (6, "2001:0DB8::1"),
        (6, "2001:0db8:0:0:0:0:0:1"),
        (6, "fe80::1%eth0"),
        ("4", "192.168.1.1"),
    ],
)
def test_host_address_rejects_noncanonical_or_mismatched_address(family, address):
    with pytest.raises(ValueError):
        HostAddress(family, address)


# ScheduleWindow


def test_schedule_window_active_at_local_time(utc_timezone):
    window = ScheduleWindow(days=frozenset({0}), start_minute=9 * 60, end_minute=17 * 60)

    monday_10 = _utc_ts(2026, 12, 28, 10, 0)
    monday_18 = _utc_ts(2026, 12, 28, 18, 0)
    monday_09 = _utc_ts(2026, 12, 28, 9, 0)
    monday_17 = _utc_ts(2026, 12, 28, 17, 0)
    tuesday_10 = _utc_ts(2026, 12, 29, 10, 0)

    assert window.active_at(monday_10) is True
    assert window.active_at(monday_09) is True
    assert window.active_at(monday_18) is False
    assert window.active_at(monday_17) is False
    assert window.active_at(tuesday_10) is False


def test_schedule_window_validates_fields():
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset(), start_minute=0, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({7}), start_minute=0, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({-1}), start_minute=0, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({0}), start_minute=60, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({0}), start_minute=120, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({0}), start_minute=-1, end_minute=60)
    with pytest.raises(ValueError):
        ScheduleWindow(days=frozenset({0}), start_minute=0, end_minute=1441)


# parse_duration


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("30m", 1800),
        ("45s", 45),
        ("2h", 7200),
        ("3d", 259200),
        ("1m", 60),
    ],
)
def test_parse_duration_returns_now_plus_seconds(text, seconds):
    result = parse_duration(text, now=1000.5)
    assert result == 1000.5 + seconds
    assert isinstance(result, float)


@pytest.mark.parametrize(
    "text",
    [
        "0s",
        "0m",
        "30x",
        "30",
        "-30m",
        "30M",
        "1.5h",
        "30 m",
        " 30m",
        "30m ",
        "",
        "00s",
        "01s",
        "s",
    ],
)
def test_parse_duration_rejects_invalid(text):
    with pytest.raises(ValueError):
        parse_duration(text, now=1000.0)


# parse_quota


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1.5GB", 1_500_000_000),
        ("1GB", 1_000_000_000),
        ("2MB", 2_000_000),
        ("1KB", 1000),
        ("42B", 42),
        ("0.5KB", 500),
        ("1gb", 1_000_000_000),
    ],
)
def test_parse_quota_decimal_units(text, expected):
    result = parse_quota(text)
    assert result == expected
    assert isinstance(result, int)


@pytest.mark.parametrize(
    "text",
    [
        "0B",
        "0KB",
        "0GB",
        "-1GB",
        "1TB",
        "1.5",
        "GB",
        "1.5.5GB",
        "1,5GB",
        "1 GB",
        " 1GB",
        "1GB ",
        "abc",
        "",
        "0.5B",
    ],
)
def test_parse_quota_rejects_invalid(text):
    with pytest.raises(ValueError):
        parse_quota(text)


# parse_schedule


def test_parse_schedule_range():
    assert parse_schedule("mon-fri 09:00-17:00") == ScheduleWindow(
        days=frozenset({0, 1, 2, 3, 4}),
        start_minute=9 * 60,
        end_minute=17 * 60,
    )


def test_parse_schedule_comma_lists_and_mixed():
    assert parse_schedule("mon,wed,fri 09:00-17:00") == ScheduleWindow(
        days=frozenset({0, 2, 4}), start_minute=540, end_minute=1020
    )
    assert parse_schedule("mon,wed-fri 09:00-17:00") == ScheduleWindow(
        days=frozenset({0, 2, 3, 4}), start_minute=540, end_minute=1020
    )
    assert parse_schedule("Mon-Fri 09:00-17:00") == ScheduleWindow(
        days=frozenset({0, 1, 2, 3, 4}), start_minute=540, end_minute=1020
    )
    assert parse_schedule("mon, wed 09:00-17:00") == ScheduleWindow(
        days=frozenset({0, 2}), start_minute=540, end_minute=1020
    )


def test_parse_schedule_single_day():
    assert parse_schedule("sun 00:00-23:59") == ScheduleWindow(
        days=frozenset({6}), start_minute=0, end_minute=1439
    )


@pytest.mark.parametrize(
    "text",
    [
        "fri-mon 09:00-17:00",
        "mon 17:00-09:00",
        "mon 09:00-09:00",
        "funday 09:00-17:00",
        "mon 9:00-17:00",
        "mon 09:60-17:00",
        "mon 24:00-24:01",
        "mon-fri",
        "mon-fri 09:00",
        "mon,,tue 09:00-17:00",
        "mon- 09:00-17:00",
        "mon-fri 09:00-17:00 extra",
        "",
    ],
)
def test_parse_schedule_rejects_invalid(text):
    with pytest.raises(ValueError):
        parse_schedule(text)


# PolicySpec


def test_policy_spec_none_defaults():
    spec = PolicySpec.none()

    assert spec.kind is PolicyKind.NONE
    assert spec.rate is None
    assert spec.profile is LimitProfile.SHAPE
    assert spec.expires_at is None
    assert spec.quota_bytes is None
    assert spec.schedule is None


def test_policy_spec_valid_limit_and_block():
    window = ScheduleWindow(frozenset({0}), 540, 1020)
    rate = BitRate(1_000_000)
    limit = PolicySpec(
        PolicyKind.LIMIT,
        rate=rate,
        profile=LimitProfile.STEALTH,
        expires_at=1234.5,
        quota_bytes=1_500_000_000,
        schedule=window,
    )

    assert limit.kind is PolicyKind.LIMIT
    assert limit.rate is rate
    assert limit.profile is LimitProfile.STEALTH
    assert limit.expires_at == 1234.5
    assert limit.quota_bytes == 1_500_000_000
    assert limit.schedule == window

    block = PolicySpec(PolicyKind.BLOCK, expires_at=99.0, schedule=window)
    assert block.kind is PolicyKind.BLOCK
    assert block.rate is None
    assert block.quota_bytes is None


def test_policy_spec_limit_requires_positive_bitrate():
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT)
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(0))
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(-1000))
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=1000)


def test_policy_spec_block_rejects_rate_and_quota():
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.BLOCK, rate=BitRate(1000))
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.BLOCK, quota_bytes=1000)


def test_policy_spec_quota_only_for_limit_and_positive():
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.NONE, quota_bytes=1000)
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=0)
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=-1)
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=1.5)
    with pytest.raises(ValueError):
        PolicySpec(PolicyKind.LIMIT, rate=BitRate(1000), quota_bytes=True)


def test_bitrate_equality_and_hash():
    assert BitRate(5) == BitRate(5)
    assert BitRate(5) != BitRate(6)
    assert (BitRate(5) == 5) is False
    assert (BitRate(5) != 5) is True
    assert hash(BitRate(5)) == hash(BitRate(5))
    assert len({BitRate(5), BitRate(5)}) == 1
    assert {BitRate(7): "x"}[BitRate(7)] == "x"

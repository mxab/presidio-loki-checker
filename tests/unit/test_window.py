from datetime import UTC, datetime, timedelta

import pytest

from pii_loki_checker.durations import format_duration, parse_duration
from pii_loki_checker.window import resolve_window


def dt(h: int, m: int = 0, d: int = 3) -> datetime:
    return datetime(2026, 12, d, h, m, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("5m", timedelta(minutes=5)),
        ("1h30m", timedelta(hours=1, minutes=30)),
        ("1d", timedelta(days=1)),
        ("250ms", timedelta(milliseconds=250)),
        ("0", timedelta(0)),
        ("0s", timedelta(0)),
    ],
)
def test_parse_duration(text: str, expected: timedelta) -> None:
    assert parse_duration(text) == expected


@pytest.mark.parametrize("text", ["", "5", "m5", "5x", "1h 30m", "-5m"])
def test_parse_duration_rejects(text: str) -> None:
    with pytest.raises(ValueError, match="invalid duration"):
        parse_duration(text)


def test_format_duration_roundtrip() -> None:
    assert format_duration(timedelta(hours=1, minutes=30)) == "1h30m"
    assert parse_duration(format_duration(timedelta(days=2, seconds=5))) == timedelta(
        days=2, seconds=5
    )


def test_last_hour_respects_lag() -> None:
    # 14:07 with 5m lag → 13:00-14:00 is full
    w = resolve_window("last-hour", now=dt(14, 7), lag=timedelta(minutes=5))
    assert (w.start, w.end) == (dt(13), dt(14))
    # 14:02 with 5m lag → 14:00 not yet full, so 12:00-13:00
    w = resolve_window("last-hour", now=dt(14, 2), lag=timedelta(minutes=5))
    assert (w.start, w.end) == (dt(12), dt(13))


def test_last_day_is_utc_midnight_aligned() -> None:
    w = resolve_window("last-day", now=dt(0, 30), lag=timedelta(minutes=5))
    assert (w.start, w.end) == (dt(0, d=2), dt(0, d=3))


def test_last_slot_aligned() -> None:
    w = resolve_window("last:15m", now=dt(14, 22), lag=timedelta(0))
    assert (w.start, w.end) == (dt(14, 0), dt(14, 15))


def test_non_utc_now_is_handled() -> None:
    from zoneinfo import ZoneInfo

    now = datetime(2026, 12, 3, 15, 7, tzinfo=ZoneInfo("Europe/Berlin"))  # 14:07 UTC
    w = resolve_window("last-hour", now=now, lag=timedelta(minutes=5))
    assert (w.start, w.end) == (dt(13), dt(14))


def test_explicit_range_overrides_preset() -> None:
    w = resolve_window(
        "last-hour",
        now=dt(20),
        lag=timedelta(minutes=5),
        start=datetime(2026, 12, 3, 10),  # naive → UTC
        end=dt(11),
    )
    assert (w.start, w.end) == (dt(10), dt(11))


def test_explicit_from_without_to_ends_at_now_minus_lag() -> None:
    w = resolve_window("last-hour", now=dt(20), lag=timedelta(minutes=5), start=dt(19))
    assert w.end == dt(19, 55)


def test_to_without_from_rejected() -> None:
    with pytest.raises(ValueError, match="--to requires --from"):
        resolve_window("last-hour", now=dt(20), lag=timedelta(0), end=dt(19))


@pytest.mark.parametrize("spec", ["yesterday", "last:", "last:abc", "last:0s"])
def test_invalid_spec(spec: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        resolve_window(spec, now=dt(20), lag=timedelta(0))

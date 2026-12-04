"""Resolve which time window a run should scan.

Presets are aligned to UTC multiples of their size so that scheduled runs neither overlap
nor leave gaps:

* ``last-hour``   — the last full clock hour
* ``last-day``    — the last full UTC day
* ``last:<dur>``  — the last full ``<dur>`` slot, e.g. ``last:15m``

A slot only counts as "full" once ``end + lag <= now`` to allow for late ingestion.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pii_loki_checker.durations import parse_duration
from pii_loki_checker.models import TimeWindow

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_PRESETS = {"last-hour": timedelta(hours=1), "last-day": timedelta(days=1)}


def preset_size(spec: str) -> timedelta:
    if spec in _PRESETS:
        return _PRESETS[spec]
    if spec.startswith("last:"):
        size = parse_duration(spec.removeprefix("last:"))
        if size <= timedelta(0):
            raise ValueError("window size must be positive")
        return size
    raise ValueError(f"unknown window spec {spec!r} (use last-hour, last-day or last:<duration>)")


def resolve_window(
    spec: str,
    *,
    now: datetime,
    lag: timedelta,
    start: datetime | None = None,
    end: datetime | None = None,
) -> TimeWindow:
    """Explicit ``start``/``end`` win over ``spec``. A missing ``end`` means ``now - lag``."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if start is not None:
        return TimeWindow(start=_utc(start), end=_utc(end) if end else now - lag)
    if end is not None:
        raise ValueError("--to requires --from")

    size = preset_size(spec)
    effective = now - lag
    slots = (effective - _EPOCH) // size
    window_end = _EPOCH + slots * size
    return TimeWindow(start=window_end - size, end=window_end)


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)

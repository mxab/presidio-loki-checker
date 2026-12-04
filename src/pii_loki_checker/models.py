"""Domain models shared across the pipeline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class TimeWindow(_Frozen):
    """Half-open time window ``[start, end)`` in UTC."""

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check(self) -> TimeWindow:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if self.start >= self.end:
            raise ValueError(f"window start {self.start} must be before end {self.end}")
        return self

    @property
    def start_ns(self) -> int:
        return to_ns(self.start)

    @property
    def end_ns(self) -> int:
        return to_ns(self.end)

    @property
    def duration(self) -> timedelta:
        return self.end - self.start


def to_ns(dt: datetime) -> int:
    delta = dt - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def from_ns(ns: int) -> datetime:
    return datetime.fromtimestamp(ns / 1_000_000_000, tz=UTC)


class LogEntry(_Frozen):
    """A single log line as returned by Loki."""

    ts_ns: int
    line: str
    stream: dict[str, str]
    structured_metadata: dict[str, str] = Field(default_factory=dict[str, str])


class ScanText(_Frozen):
    """A piece of text extracted from a log entry that is sent to the analyzer.

    ``field`` names the origin: ``line``, ``line.<json.path>`` or ``sm.<key>``.
    """

    field: str
    text: str


class Detection(_Frozen):
    """A PII span reported by the analyzer — offsets only, never the matched text."""

    entity_type: str
    start: int
    end: int
    score: float


class Finding(BaseModel):
    """PII found in one unique text of one stream, aggregated over a run.

    Contains no raw PII: only a masked excerpt, offsets, and a keyed hash of the text.
    """

    target: str
    stream: dict[str, str]
    field: str
    text_hash: str
    masked_excerpt: str
    detections: list[Detection]
    occurrences: int = 1
    first_seen_ns: int
    last_seen_ns: int

    @computed_field
    @property
    def entity_types(self) -> list[str]:
        return sorted({d.entity_type for d in self.detections})

    @computed_field
    @property
    def loki_selector(self) -> str:
        """LogQL stream selector pointing back at the source stream (for drill-down links)."""
        pairs = (f'{k}="{_logql_escape(v)}"' for k, v in sorted(self.stream.items()))
        return "{" + ", ".join(pairs) + "}"

    @computed_field
    @property
    def first_seen(self) -> datetime:
        return from_ns(self.first_seen_ns)

    @computed_field
    @property
    def last_seen(self) -> datetime:
        return from_ns(self.last_seen_ns)


def _logql_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


class TargetStats(BaseModel):
    target: str
    lines_scanned: int = 0
    lines_with_findings: int = 0
    texts_analyzed: int = 0
    detections: int = 0
    analyze_errors: int = 0
    json_parse_failures: int = 0
    max_lines_reached: bool = False
    failed: bool = False
    error: str | None = None


class RunSummary(BaseModel):
    window: TimeWindow
    started_at: datetime
    finished_at: datetime
    targets: list[TargetStats]
    unique_findings: int

    @computed_field
    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    @computed_field
    @property
    def failed(self) -> bool:
        return any(t.failed for t in self.targets)

    @computed_field
    @property
    def has_findings(self) -> bool:
        return any(t.detections > 0 for t in self.targets)

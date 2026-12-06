"""Sink protocol and helpers shared by all sinks."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Protocol

from pii_loki_checker.config import TargetConfig
from pii_loki_checker.models import Detection, Finding, LogEntry, RunSummary

RESERVED_LABELS = frozenset({"target", "entity_type", "field", "job", "instance"})
_INVALID = re.compile(r"[^a-zA-Z0-9_]")


class FindingSink(Protocol):
    """Receives per-line events while scanning and the aggregated result at the end.

    ``record_*`` are called on the event loop and must be cheap and non-blocking.
    ``finish`` may block (network push, flush) — the runner calls it in a worker thread.
    """

    def record_line(self, target: TargetConfig, entry: LogEntry, has_findings: bool) -> None: ...

    def record_detections(
        self,
        target: TargetConfig,
        entry: LogEntry,
        field: str,
        detections: Sequence[Detection],
    ) -> None: ...

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None: ...


class NullSink:
    def record_line(self, target: TargetConfig, entry: LogEntry, has_findings: bool) -> None:
        pass

    def record_detections(
        self,
        target: TargetConfig,
        entry: LogEntry,
        field: str,
        detections: Sequence[Detection],
    ) -> None:
        pass

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None:
        pass


def metric_label_name(stream_label: str, prefix: str = "") -> str:
    """Sanitize a stream label for use as a metric label, avoiding reserved names."""
    name = prefix + _INVALID.sub("_", stream_label)
    if not name or name[0].isdigit() or name in RESERVED_LABELS or name.startswith("__"):
        name = f"stream_{name}"
    return name


class MetricLabelSchema:
    """Fixed label set across all targets (Prometheus needs one label set per metric).

    Targets that don't select a given stream label report it as an empty string.
    """

    def __init__(self, targets: Sequence[TargetConfig], prefix: str = "") -> None:
        self.stream_labels: dict[str, str] = {}
        for t in targets:
            for label in t.metric_labels:
                self.stream_labels.setdefault(label, metric_label_name(label, prefix))
        self.with_field = any(t.scan.field_as_metric_label for t in targets)

    @property
    def line_label_names(self) -> list[str]:
        return ["target", *self.stream_labels.values()]

    @property
    def finding_label_names(self) -> list[str]:
        names = ["target", "entity_type", *self.stream_labels.values()]
        return [*names, "field"] if self.with_field else names

    def line_labels(self, target: TargetConfig, entry: LogEntry) -> dict[str, str]:
        labels = {"target": target.name}
        for stream_label, metric_name in self.stream_labels.items():
            selected = stream_label in target.metric_labels
            labels[metric_name] = entry.stream.get(stream_label, "") if selected else ""
        return labels

    def finding_labels(
        self, target: TargetConfig, entry: LogEntry, field: str, entity_type: str
    ) -> dict[str, str]:
        labels = self.line_labels(target, entry)
        labels["entity_type"] = entity_type
        if self.with_field:
            labels["field"] = field if target.scan.field_as_metric_label else ""
        return labels

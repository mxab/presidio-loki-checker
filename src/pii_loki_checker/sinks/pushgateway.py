"""Push per-run metrics to a Prometheus Pushgateway.

Values pushed are totals *for the last run* (the group is replaced on every push).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    disable_created_metrics,
    push_to_gateway,  # pyright: ignore[reportUnknownVariableType]
    pushadd_to_gateway,  # pyright: ignore[reportUnknownVariableType]
)
from prometheus_client.exposition import basic_auth_handler, default_handler

from pii_loki_checker.config import PushgatewaySinkConfig, TargetConfig
from pii_loki_checker.models import Detection, Finding, LogEntry, RunSummary
from pii_loki_checker.sinks.base import MetricLabelSchema

type _Handler = Callable[..., Callable[[], None]]


class PushgatewaySink:
    def __init__(
        self,
        cfg: PushgatewaySinkConfig,
        targets: Sequence[TargetConfig],
        *,
        label_prefix: str = "",
    ) -> None:
        self._cfg = cfg
        self._schema = MetricLabelSchema(targets, label_prefix)
        # Per-run pushes make *_created series meaningless noise.
        disable_created_metrics()
        self.registry = CollectorRegistry()
        r = self.registry
        self._findings = Counter(
            "pii_findings",
            "PII detections (every occurrence)",
            self._schema.finding_label_names,
            registry=r,
        )
        self._lines = Counter(
            "pii_lines_scanned", "Log lines scanned", self._schema.line_label_names, registry=r
        )
        self._lines_with = Counter(
            "pii_lines_with_findings",
            "Log lines containing at least one detection",
            self._schema.line_label_names,
            registry=r,
        )
        self._errors = Counter(
            "pii_analyze_errors", "Texts that failed analysis", ["target"], registry=r
        )
        self._json_failures = Counter(
            "pii_json_parse_failures",
            "Lines that failed JSON parsing in json mode",
            ["target"],
            registry=r,
        )
        self._max_lines = Counter(
            "pii_max_lines_reached", "Runs that hit max_lines", ["target"], registry=r
        )
        self._target_failed = Gauge(
            "pii_target_failed", "1 if scanning the target failed", ["target"], registry=r
        )
        self._duration = Gauge("pii_run_duration_seconds", "Run duration", registry=r)
        self._window_start = Gauge(
            "pii_window_start_timestamp_seconds", "Start of scanned window", registry=r
        )
        self._window_end = Gauge(
            "pii_window_end_timestamp_seconds", "End of scanned window", registry=r
        )
        self._last_success = Gauge(
            "pii_run_last_success_timestamp_seconds",
            "Finish time of the last fully successful run",
            registry=r,
        )

    def record_line(self, target: TargetConfig, entry: LogEntry, has_findings: bool) -> None:
        labels = self._schema.line_labels(target, entry)
        self._lines.labels(**labels).inc()
        if has_findings:
            self._lines_with.labels(**labels).inc()

    def record_detections(
        self,
        target: TargetConfig,
        entry: LogEntry,
        field: str,
        detections: Sequence[Detection],
    ) -> None:
        for d in detections:
            labels = self._schema.finding_labels(target, entry, field, d.entity_type)
            self._findings.labels(**labels).inc()

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None:
        for t in summary.targets:
            self._errors.labels(target=t.target).inc(t.analyze_errors)
            self._json_failures.labels(target=t.target).inc(t.json_parse_failures)
            self._max_lines.labels(target=t.target).inc(1 if t.max_lines_reached else 0)
            self._target_failed.labels(target=t.target).set(1 if t.failed else 0)
        self._duration.set(summary.duration_seconds)
        self._window_start.set(summary.window.start.timestamp())
        self._window_end.set(summary.window.end.timestamp())
        if not summary.failed:
            self._last_success.set(summary.finished_at.timestamp())
            # Push everything, replacing the group from the previous run.
            push_to_gateway(**self._push_kwargs())
        else:
            # Don't overwrite last_success from an earlier good run: push without it.
            self.registry.unregister(self._last_success)
            pushadd_to_gateway(**self._push_kwargs())

    def _push_kwargs(self) -> dict[str, Any]:
        return {
            "gateway": self._cfg.url,
            "job": self._cfg.job,
            "registry": self.registry,
            "grouping_key": self._cfg.grouping_key,
            "handler": self._handler(),
        }

    def _handler(self) -> _Handler:
        cfg = self._cfg
        if cfg.username is None or cfg.password is None:
            return default_handler
        user, password = cfg.username, cfg.password.get_secret_value()

        def handler(
            url: str,
            method: str,
            timeout: float | None,
            headers: list[tuple[str, str]],
            data: bytes,
        ) -> Callable[[], None]:
            return basic_auth_handler(url, method, timeout, headers, data, user, password)

        return handler

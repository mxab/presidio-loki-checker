"""Export metrics and finding logs via OTLP/gRPC (e.g. to an OTel Collector or Grafana Alloy).

Each run is a fresh process, so counters start at 0 and are exported once on ``finish``.
"""

from __future__ import annotations

from collections.abc import Sequence

from opentelemetry.exporter.otlp.proto.grpc._log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource

from pii_loki_checker.config import OtlpSinkConfig, TargetConfig
from pii_loki_checker.models import Detection, Finding, LogEntry, RunSummary
from pii_loki_checker.sinks.base import MetricLabelSchema

_NEVER_MS = 365 * 24 * 3600 * 1000  # export only on force_flush


class OtlpSink:
    def __init__(
        self,
        cfg: OtlpSinkConfig,
        targets: Sequence[TargetConfig],
        *,
        label_prefix: str = "",
        metric_exporter: OTLPMetricExporter | None = None,
        log_exporter: OTLPLogExporter | None = None,
    ) -> None:
        self._schema = MetricLabelSchema(targets, label_prefix)
        resource = Resource.create({"service.name": cfg.service_name})
        headers = cfg.headers or None

        self._meter_provider: MeterProvider | None = None
        self._logger_provider: LoggerProvider | None = None

        if "metrics" in cfg.signals:
            exporter = metric_exporter or OTLPMetricExporter(
                endpoint=cfg.endpoint, insecure=cfg.insecure, headers=headers
            )
            reader = PeriodicExportingMetricReader(exporter, export_interval_millis=_NEVER_MS)
            self._meter_provider = MeterProvider(resource=resource, metric_readers=[reader])
            meter = self._meter_provider.get_meter("pii_loki_checker")
            self._findings = meter.create_counter(
                "pii_findings", description="PII detections (every occurrence)"
            )
            self._lines = meter.create_counter("pii_lines_scanned", description="Lines scanned")
            self._lines_with = meter.create_counter(
                "pii_lines_with_findings", description="Lines with at least one detection"
            )
            self._errors = meter.create_counter("pii_analyze_errors")
            self._json_failures = meter.create_counter("pii_json_parse_failures")
            self._max_lines = meter.create_counter("pii_max_lines_reached")
            self._target_failed = meter.create_gauge("pii_target_failed")
            self._duration = meter.create_gauge("pii_run_duration", unit="s")
            self._window_start = meter.create_gauge("pii_window_start_timestamp", unit="s")
            self._window_end = meter.create_gauge("pii_window_end_timestamp", unit="s")
            self._last_success = meter.create_gauge("pii_run_last_success_timestamp", unit="s")

        if "logs" in cfg.signals:
            exporter_logs = log_exporter or OTLPLogExporter(
                endpoint=cfg.endpoint, insecure=cfg.insecure, headers=headers
            )
            self._logger_provider = LoggerProvider(resource=resource)
            self._logger_provider.add_log_record_processor(BatchLogRecordProcessor(exporter_logs))
            self._logger = self._logger_provider.get_logger("pii_loki_checker")

    def record_line(self, target: TargetConfig, entry: LogEntry, has_findings: bool) -> None:
        if self._meter_provider is None:
            return
        labels = self._schema.line_labels(target, entry)
        self._lines.add(1, labels)
        if has_findings:
            self._lines_with.add(1, labels)

    def record_detections(
        self,
        target: TargetConfig,
        entry: LogEntry,
        field: str,
        detections: Sequence[Detection],
    ) -> None:
        if self._meter_provider is None:
            return
        for d in detections:
            self._findings.add(1, self._schema.finding_labels(target, entry, field, d.entity_type))

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None:
        if self._meter_provider is not None:
            for t in summary.targets:
                attrs = {"target": t.target}
                self._errors.add(t.analyze_errors, attrs)
                self._json_failures.add(t.json_parse_failures, attrs)
                self._max_lines.add(1 if t.max_lines_reached else 0, attrs)
                self._target_failed.set(1 if t.failed else 0, attrs)
            self._duration.set(summary.duration_seconds)
            self._window_start.set(summary.window.start.timestamp())
            self._window_end.set(summary.window.end.timestamp())
            if not summary.failed:
                self._last_success.set(summary.finished_at.timestamp())
            self._meter_provider.force_flush()
            self._meter_provider.shutdown()

        if self._logger_provider is not None:
            for f in findings:
                attributes: dict[str, str | int | float | list[str]] = {
                    "event": "pii_finding",
                    "target": f.target,
                    "field": f.field,
                    "text_hash": f.text_hash,
                    "entity_types": f.entity_types,
                    "occurrences": f.occurrences,
                    "first_seen": f.first_seen.isoformat(),
                    "last_seen": f.last_seen.isoformat(),
                    "max_score": max(d.score for d in f.detections),
                    "loki_selector": f.loki_selector,
                    # Padded ms range for Grafana Explore drill-down links.
                    "link_from_ms": f.first_seen_ns // 1_000_000 - 1000,
                    "link_to_ms": f.last_seen_ns // 1_000_000 + 1000,
                    "detections": [
                        f"{d.entity_type}:{d.start}-{d.end}:{d.score:.2f}" for d in f.detections
                    ],
                }
                attributes.update({f"stream.{k}": v for k, v in f.stream.items()})
                self._logger.emit(
                    timestamp=f.first_seen_ns,
                    severity_number=SeverityNumber.WARN,
                    severity_text="WARN",
                    body=f.masked_excerpt,
                    attributes=attributes,
                    event_name="pii_finding",
                )
            self._logger.emit(
                severity_number=SeverityNumber.ERROR if summary.failed else SeverityNumber.INFO,
                body=(
                    f"pii run finished: {summary.unique_findings} unique findings, "
                    f"failed={summary.failed}"
                ),
                attributes={
                    "event": "pii_run_summary",
                    "window_start": summary.window.start.isoformat(),
                    "window_end": summary.window.end.isoformat(),
                    "unique_findings": summary.unique_findings,
                    "duration_seconds": summary.duration_seconds,
                    "failed": summary.failed,
                },
                event_name="pii_run_summary",
            )
            self._logger_provider.force_flush()
            self._logger_provider.shutdown()

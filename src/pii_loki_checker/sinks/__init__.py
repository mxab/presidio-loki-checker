"""Output sinks for findings and metrics."""

from __future__ import annotations

from collections.abc import Sequence

from pii_loki_checker.config import (
    OtlpSinkConfig,
    PushgatewaySinkConfig,
    Settings,
    StdoutJsonSinkConfig,
)
from pii_loki_checker.sinks.base import FindingSink, NullSink
from pii_loki_checker.sinks.console import ConsoleSink
from pii_loki_checker.sinks.pushgateway import PushgatewaySink
from pii_loki_checker.sinks.stdout_json import StdoutJsonSink

__all__ = ["ConsoleSink", "FindingSink", "NullSink", "build_sinks"]


def build_sinks(settings: Settings, dry_run: bool) -> Sequence[FindingSink]:
    """Instantiate configured sinks. A dry run replaces them all with the console table."""
    if dry_run:
        return [ConsoleSink()]
    sinks: list[FindingSink] = []
    for cfg in settings.sinks:
        match cfg:
            case StdoutJsonSinkConfig():
                sinks.append(StdoutJsonSink())
            case PushgatewaySinkConfig():
                sinks.append(
                    PushgatewaySink(
                        cfg, settings.targets, label_prefix=settings.metric_label_prefix
                    )
                )
            case OtlpSinkConfig():
                # Imported lazily: the OTel/gRPC stack is heavy and optional at runtime.
                from pii_loki_checker.sinks.otlp import OtlpSink  # noqa: PLC0415

                sinks.append(
                    OtlpSink(cfg, settings.targets, label_prefix=settings.metric_label_prefix)
                )
    return sinks

import pytest

from pii_loki_checker.config import TargetConfig
from pii_loki_checker.models import LogEntry
from pii_loki_checker.sinks.base import MetricLabelSchema, metric_label_name


@pytest.mark.parametrize(
    ("stream_label", "prefix", "expected"),
    [
        ("service_name", "", "service_name"),
        ("service_name", "log_", "log_service_name"),
        ("service.namespace", "log_", "log_service_namespace"),
        # reserved names are renamed without a prefix, and freed by one
        ("job", "", "stream_job"),
        ("job", "log_", "log_job"),
        ("9lives", "", "stream_9lives"),
        ("9lives", "log_", "log_9lives"),
    ],
)
def test_metric_label_name(stream_label: str, prefix: str, expected: str) -> None:
    assert metric_label_name(stream_label, prefix) == expected


def test_schema_applies_prefix_to_stream_labels_only() -> None:
    target = TargetConfig.model_validate(
        {
            "name": "otel",
            "query": '{deployment_environment_name="production"}',
            "metric_labels": ["service_name", "deployment_environment_name"],
            "scan": {"field_as_metric_label": True},
        }
    )
    schema = MetricLabelSchema([target], prefix="log_")
    entry = LogEntry(
        ts_ns=1,
        line="x",
        stream={"service_name": "cart", "deployment_environment_name": "production"},
        structured_metadata={},
    )

    assert schema.finding_labels(target, entry, "line", "EMAIL_ADDRESS") == {
        "target": "otel",
        "entity_type": "EMAIL_ADDRESS",
        "log_service_name": "cart",
        "log_deployment_environment_name": "production",
        "field": "line",
    }

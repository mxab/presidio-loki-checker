"""Full run through the DI container with Loki and Presidio faked at the HTTP layer."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from typer.testing import CliRunner

from pii_loki_checker.cli import ExitCode, app, execute, exit_code
from pii_loki_checker.config import Settings
from pii_loki_checker.models import TimeWindow
from pii_loki_checker.runner import RunOptions
from pii_loki_checker.sinks import pushgateway

LOKI = "http://loki:3100"
PRESIDIO = "http://presidio:3000"
EMAIL = "alice@example.com"
WINDOW = TimeWindow(
    start=datetime(2026, 12, 3, 13, tzinfo=UTC), end=datetime(2026, 12, 3, 14, tzinfo=UTC)
)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def fake_presidio(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    if body["text"] == "boom":
        return httpx.Response(500, text="analyzer exploded")
    hits = [
        {"entity_type": "EMAIL_ADDRESS", "start": m.start(), "end": m.end(), "score": 1.0}
        for m in EMAIL_RE.finditer(body["text"])
    ]
    return httpx.Response(200, json=hits)


def loki_payload() -> dict[str, Any]:
    s = WINDOW.start_ns
    values = [
        [str(s + 1), f"login ok for {EMAIL}"],
        [str(s + 2), f"login ok for {EMAIL}"],
        [
            str(s + 3),
            "healthcheck ok",
            {"structuredMetadata": {"user_email": "bob@example.org", "trace_id": "x@y.z"}},
        ],
        [str(s + 4), "boom"],
    ]
    return {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [
                {"stream": {"app": "shop", "namespace": "prod", "pod": "p1"}, "values": values}
            ],
        },
    }


def settings(**overrides: Any) -> Settings:
    data: dict[str, Any] = {
        "loki": {"url": LOKI},
        "presidio": {"url": PRESIDIO, "max_retries": 0},
        "targets": [
            {
                "name": "shop",
                "query": '{app="shop"}',
                "languages": ["en"],
                "metric_labels": ["namespace"],
            }
        ],
        "sinks": [{"type": "stdout_json"}, {"type": "pushgateway", "url": "http://pgw:9091"}],
        "hash_key": "k",
    }
    data.update(overrides)
    return Settings.model_validate(data)


@pytest.fixture
def pushed(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def capture(**kw: Any) -> None:
        calls.append(kw)

    monkeypatch.setattr(pushgateway, "push_to_gateway", capture)
    monkeypatch.setattr(pushgateway, "pushadd_to_gateway", capture)
    return calls


@respx.mock
async def test_full_run(capsys: pytest.CaptureFixture[str], pushed: list[dict[str, Any]]) -> None:
    respx.get(f"{LOKI}/loki/api/v1/query_range").respond(json=loki_payload())
    presidio = respx.post(f"{PRESIDIO}/analyze").mock(side_effect=fake_presidio)

    summary = await execute(settings(), RunOptions(window=WINDOW))

    [stats] = summary.targets
    assert stats.lines_scanned == 4
    assert stats.lines_with_findings == 3
    assert stats.detections == 3  # 2x line email + 1x structured metadata email
    assert stats.analyze_errors == 1
    assert not summary.failed
    assert exit_code(summary, fail_on_findings=True) == ExitCode.FINDINGS
    # duplicate line analyzed once; trace_id excluded by default
    assert presidio.call_count == 4

    out = capsys.readouterr().out
    assert EMAIL not in out
    assert "bob@example.org" not in out
    records = [json.loads(line) for line in out.splitlines()]
    findings = [r for r in records if r["event"] == "pii_finding"]
    assert {(f["field"], f["occurrences"]) for f in findings} == {("line", 2), ("sm.user_email", 1)}
    line_finding = next(f for f in findings if f["field"] == "line")
    assert line_finding["masked_excerpt"] == "login ok for <EMAIL_ADDRESS>"
    assert line_finding["text_hash"].startswith("hmac-sha256:")
    assert records[-1]["event"] == "pii_run_summary"

    [push] = pushed
    registry = push["registry"]
    assert (
        registry.get_sample_value(
            "pii_findings_total",
            {"target": "shop", "entity_type": "EMAIL_ADDRESS", "namespace": "prod"},
        )
        == 3
    )
    assert (
        registry.get_sample_value(
            "pii_lines_scanned_total", {"target": "shop", "namespace": "prod"}
        )
        == 4
    )
    assert registry.get_sample_value("pii_analyze_errors_total", {"target": "shop"}) == 1
    assert registry.get_sample_value("pii_run_last_success_timestamp_seconds") is not None


@respx.mock
async def test_loki_failure_marks_run_failed(
    capsys: pytest.CaptureFixture[str], pushed: list[dict[str, Any]]
) -> None:
    respx.get(f"{LOKI}/loki/api/v1/query_range").respond(400, text="parse error")
    summary = await execute(settings(), RunOptions(window=WINDOW))
    assert summary.failed
    assert "parse error" in (summary.targets[0].error or "")
    assert exit_code(summary, fail_on_findings=True) == ExitCode.FAILED
    [push] = pushed
    assert push["registry"].get_sample_value("pii_run_last_success_timestamp_seconds") is None
    capsys.readouterr()


@respx.mock
async def test_max_lines(pushed: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]) -> None:
    respx.get(f"{LOKI}/loki/api/v1/query_range").respond(json=loki_payload())
    respx.post(f"{PRESIDIO}/analyze").mock(side_effect=fake_presidio)
    s = settings(
        targets=[{"name": "shop", "query": '{app="shop"}', "languages": ["en"], "max_lines": 2}]
    )
    summary = await execute(s, RunOptions(window=WINDOW))
    assert summary.targets[0].lines_scanned == 2
    assert summary.targets[0].max_lines_reached
    capsys.readouterr()


async def test_unknown_target_rejected() -> None:
    with pytest.raises(ValueError, match="unknown target"):
        await execute(settings(), RunOptions(window=WINDOW, targets=("nope",)))


@respx.mock
def test_cli_dry_run_exit_codes(tmp_path: Path) -> None:
    respx.get(f"{LOKI}/loki/api/v1/query_range").respond(json=loki_payload())
    respx.post(f"{PRESIDIO}/analyze").mock(side_effect=fake_presidio)
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        f"""
loki: {{url: {LOKI}}}
presidio: {{url: {PRESIDIO}, max_retries: 0}}
targets: [{{name: shop, query: '{{app="shop"}}', languages: [en]}}]
"""
    )
    args = [
        "run",
        "-c",
        str(cfg),
        "--from",
        "2026-12-03T13:00:00",
        "--to",
        "2026-12-03T14:00:00",
        "--dry-run",
    ]
    runner = CliRunner(env={"COLUMNS": "200"})
    result = runner.invoke(app, args)
    assert result.exit_code == ExitCode.FINDINGS, result.output
    assert "<EMAIL_ADDRESS>" in result.output
    assert EMAIL not in result.output

    result = runner.invoke(app, [*args, "--no-fail-on-findings"])
    assert result.exit_code == ExitCode.OK, result.output


def test_cli_config_error(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["run", "-c", str(tmp_path / "missing.yaml")])
    assert result.exit_code == ExitCode.FAILED


@respx.mock
async def test_metric_label_prefix(pushed: list[dict[str, Any]]) -> None:
    respx.get(f"{LOKI}/loki/api/v1/query_range").respond(json=loki_payload())
    respx.post(f"{PRESIDIO}/analyze").mock(side_effect=fake_presidio)

    await execute(settings(metric_label_prefix="log_"), RunOptions(window=WINDOW))

    [push] = pushed
    labels = {"target": "shop", "entity_type": "EMAIL_ADDRESS", "log_namespace": "prod"}
    assert push["registry"].get_sample_value("pii_findings_total", labels) == 3

"""Runs against the local compose stack: `mise run dev:up && mise run test:integration`."""

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from pii_loki_checker.cli import execute
from pii_loki_checker.config import Settings
from pii_loki_checker.models import TimeWindow, to_ns
from pii_loki_checker.runner import RunOptions

pytestmark = pytest.mark.integration

LOKI = os.environ.get("IT_LOKI_URL", "http://localhost:3100")
PRESIDIO = os.environ.get("IT_PRESIDIO_URL", "http://localhost:5002")

RAW_PII = [
    "alice.smith@example.com",
    "DE89 3704 0044 0532 0130 00",
    "4111 1111 1111 1111",
    "carol@example.org",
]


def _reachable() -> bool:
    try:
        return (
            httpx.get(f"{LOKI}/ready", timeout=2).status_code == 200
            and httpx.get(f"{PRESIDIO}/health", timeout=2).status_code == 200
        )
    except httpx.HTTPError:
        return False


@pytest.fixture(scope="module")
def seeded() -> tuple[str, TimeWindow]:
    if not _reachable():
        pytest.skip("local stack not running (mise run dev:up)")
    run_id = uuid.uuid4().hex[:12]
    # A full past hour, isolated by run_id. Must stay within Loki's query_ingesters_within (3h)
    # because nothing has been flushed to the store yet.
    start = (datetime.now(UTC) - timedelta(hours=2)).replace(minute=0, second=0, microsecond=0)
    window = TimeWindow(start=start, end=start + timedelta(hours=1))
    base = to_ns(start) + 1_000_000_000

    values: list[list[Any]] = []
    for i in range(20):
        values.append([str(base + i * 1_000_000), f"GET /health 200 {i}ms"])
    # 5 identical lines at the very same nanosecond → exercises boundary dedup in pagination
    same_ns = str(base + 50_000_000)
    values.extend([same_ns, f"login ok for {RAW_PII[0]} attempt {k}"] for k in range(5))
    values.append([str(base + 60_000_000), f"Überweisung an IBAN {RAW_PII[1]} ausgeführt"])
    values.append([str(base + 70_000_000), f"payment with card {RAW_PII[2]} declined"])
    values.append(
        [
            str(base + 80_000_000),
            json.dumps({"msg": "checkout done"}),
            {"user_email": RAW_PII[3], "trace_id": "deadbeef"},
        ]
    )
    # Outside the window: must not be scanned
    values.append([str(to_ns(window.end) + 1_000), f"late {RAW_PII[0]}"])

    resp = httpx.post(
        f"{LOKI}/loki/api/v1/push",
        json={"streams": [{"stream": {"job": "pii-it", "run_id": run_id}, "values": values}]},
        timeout=10,
    )
    resp.raise_for_status()
    return run_id, window


async def test_end_to_end_against_real_services(
    seeded: tuple[str, TimeWindow], capsys: pytest.CaptureFixture[str]
) -> None:
    run_id, window = seeded
    settings = Settings.model_validate(
        {
            "loki": {"url": LOKI, "page_size": 7},
            "presidio": {"url": PRESIDIO},
            "targets": [
                {
                    "name": "it",
                    "query": f'{{job="pii-it", run_id="{run_id}"}}',
                    "languages": ["en", "de"],
                    "entities": ["EMAIL_ADDRESS", "IBAN_CODE", "CREDIT_CARD"],
                }
            ],
            "sinks": [{"type": "stdout_json"}],
            "hash_key": "it-key",
        }
    )
    summary = await execute(settings, RunOptions(window=window))
    out = capsys.readouterr().out

    [stats] = summary.targets
    assert not stats.failed, stats.error
    assert stats.lines_scanned == 28  # 20 + 5 same-ns + 3, late line excluded
    assert stats.lines_with_findings == 8

    findings = [json.loads(line) for line in out.splitlines()]
    findings = [f for f in findings if f["event"] == "pii_finding"]
    entities = {(f["field"], e) for f in findings for e in f["entity_types"]}
    assert ("line", "EMAIL_ADDRESS") in entities
    assert ("line", "IBAN_CODE") in entities
    assert ("line", "CREDIT_CARD") in entities
    assert ("sm.user_email", "EMAIL_ADDRESS") in entities  # categorize-labels path
    assert all(f["text_hash"].startswith("hmac-sha256:") for f in findings)

    for raw in RAW_PII:
        assert raw not in out, f"raw PII leaked into output: {raw}"

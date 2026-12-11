from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx

from pii_loki_checker.config import BasicAuth, BearerAuth, LokiConfig
from pii_loki_checker.loki import LokiClient, LokiError, build_http_client
from pii_loki_checker.models import LogEntry, TimeWindow

URL = "http://loki:3100"
WINDOW = TimeWindow(
    start=datetime(2026, 12, 3, 13, tzinfo=UTC), end=datetime(2026, 12, 3, 14, tzinfo=UTC)
)


def streams(*results: dict[str, Any]) -> dict[str, Any]:
    return {"status": "success", "data": {"resultType": "streams", "result": list(results)}}


async def collect(client: LokiClient, **kw: Any) -> list[LogEntry]:
    return [e async for e in client.iter_entries('{app="x"}', WINDOW, **kw)]


def make(cfg: LokiConfig) -> LokiClient:
    return LokiClient(build_http_client(cfg), cfg)


@respx.mock
async def test_paginates_forward_and_dedups_boundary() -> None:
    cfg = LokiConfig(url=URL, page_size=3)
    s = WINDOW.start_ns
    pages = [
        streams(
            {
                "stream": {"app": "x"},
                "values": [[str(s + 1), "a"], [str(s + 2), "b"], [str(s + 3), "c1"]],
            }
        ),
        # next page starts at s+3 and repeats c1, then new entries
        streams(
            {
                "stream": {"app": "x"},
                "values": [[str(s + 3), "c1"], [str(s + 3), "c2"], [str(s + 4), "d"]],
            }
        ),
        streams({"stream": {"app": "x"}, "values": [[str(s + 4), "d"], [str(s + 5), "e"]]}),
    ]
    route = respx.get(f"{URL}/loki/api/v1/query_range").mock(
        side_effect=[httpx.Response(200, json=p) for p in pages]
    )
    entries = await collect(make(cfg))
    assert [e.line for e in entries] == ["a", "b", "c1", "c2", "d", "e"]
    starts = [int(c.request.url.params["start"]) for c in route.calls]
    assert starts == [s, s + 3, s + 4]
    params = route.calls[0].request.url.params
    assert params["direction"] == "forward"
    assert params["limit"] == "3"
    assert int(params["end"]) == WINDOW.end_ns


@respx.mock
async def test_merges_multiple_streams_in_time_order() -> None:
    s = WINDOW.start_ns
    respx.get(f"{URL}/loki/api/v1/query_range").respond(
        json=streams(
            {"stream": {"pod": "1"}, "values": [[str(s + 2), "b"]]},
            {"stream": {"pod": "2"}, "values": [[str(s + 1), "a"]]},
        )
    )
    entries = await collect(make(LokiConfig(url=URL)))
    assert [(e.line, e.stream["pod"]) for e in entries] == [("a", "2"), ("b", "1")]


@respx.mock
async def test_categorized_structured_metadata() -> None:
    s = WINDOW.start_ns
    respx.get(f"{URL}/loki/api/v1/query_range").respond(
        json=streams(
            {
                "stream": {"app": "x"},
                "values": [
                    [
                        str(s),
                        "msg",
                        {"structuredMetadata": {"user_email": "a@b.c"}, "parsed": {"p": "1"}},
                    ],
                ],
            }
        )
    )
    [e] = await collect(make(LokiConfig(url=URL)))
    assert e.stream == {"app": "x"}
    assert e.structured_metadata == {"user_email": "a@b.c"}


@respx.mock
async def test_fallback_splits_labels_by_configured_keys() -> None:
    s = WINDOW.start_ns
    respx.get(f"{URL}/loki/api/v1/query_range").respond(
        json=streams({"stream": {"app": "x", "user_email": "a@b.c"}, "values": [[str(s), "m"]]})
    )
    [e] = await collect(make(LokiConfig(url=URL)), structured_metadata_keys=["user_email"])
    assert e.stream == {"app": "x"}
    assert e.structured_metadata == {"user_email": "a@b.c"}


@respx.mock
async def test_headers_basic_auth_and_tenant() -> None:
    route = respx.get(f"{URL}/loki/api/v1/query_range").respond(json=streams())
    cfg = LokiConfig(url=URL, tenant_id="team-a", auth=BasicAuth(username="u", password="p"))  # pyright: ignore[reportArgumentType]
    await collect(make(cfg))
    headers = route.calls[0].request.headers
    assert headers["X-Scope-OrgID"] == "team-a"
    assert headers["Authorization"].startswith("Basic ")
    assert headers["X-Loki-Response-Encoding-Flags"] == "categorize-labels"


@respx.mock
async def test_bearer_via_grafana_proxy() -> None:
    proxy = "https://grafana.example/api/datasources/proxy/uid/loki"
    route = respx.get(f"{proxy}/loki/api/v1/query_range").respond(json=streams())
    cfg = LokiConfig(url=proxy + "/", auth=BearerAuth(token="glsa"))  # pyright: ignore[reportArgumentType]
    await collect(make(cfg))
    assert route.calls[0].request.headers["Authorization"] == "Bearer glsa"


@respx.mock
async def test_retries_then_raises() -> None:
    route = respx.get(f"{URL}/loki/api/v1/query_range").respond(503, text="busy")
    with pytest.raises(LokiError, match="503"):
        await collect(make(LokiConfig(url=URL, max_retries=1)))
    assert route.call_count == 2


@respx.mock
async def test_rejects_metric_queries() -> None:
    respx.get(f"{URL}/loki/api/v1/query_range").respond(
        json={"status": "success", "data": {"resultType": "matrix", "result": []}}
    )
    with pytest.raises(LokiError, match="log query"):
        await collect(make(LokiConfig(url=URL)))


@respx.mock
async def test_tls_server_name_sent_as_sni_extension() -> None:
    cfg = LokiConfig.model_validate(
        {"url": "https://10.0.0.5:8443", "tls": {"server_name": "loki.internal"}}
    )
    route = respx.get("https://10.0.0.5:8443/loki/api/v1/query_range").mock(
        return_value=httpx.Response(200, json=streams())
    )
    assert await collect(make(cfg)) == []
    assert route.calls[0].request.extensions["sni_hostname"] == "loki.internal"

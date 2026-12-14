import asyncio
import json
from collections.abc import Sequence

import httpx
import pytest
import respx

from pii_loki_checker.analyzer import (
    AnalysisService,
    AnalyzeError,
    AnalyzeOptions,
    PresidioHttpAnalyzer,
    build_http_client,
    merge_detections,
)
from pii_loki_checker.config import PresidioConfig
from pii_loki_checker.models import Detection

URL = "http://presidio:3000"
OPTS = AnalyzeOptions(languages=("en",), entities=None, score_threshold=0.5, allow_list=())


def analyzer(max_retries: int = 3) -> PresidioHttpAnalyzer:
    cfg = PresidioConfig(url=URL, max_retries=max_retries)
    return PresidioHttpAnalyzer(build_http_client(cfg), cfg)


@respx.mock
async def test_request_body_and_parsing() -> None:
    route = respx.post(f"{URL}/analyze").respond(
        json=[
            {"entity_type": "EMAIL_ADDRESS", "start": 0, "end": 5, "score": 1.0},
            {"entity_type": "PERSON", "start": 6, "end": 9, "score": 0.3},
        ]
    )
    opts = AnalyzeOptions(
        languages=("de",), entities=("EMAIL_ADDRESS",), score_threshold=0.5, allow_list=("x@y",)
    )
    result = await analyzer().analyze("a@b.c Bob", "de", opts)
    assert result == [Detection(entity_type="EMAIL_ADDRESS", start=0, end=5, score=1.0)]
    body = json.loads(route.calls[0].request.content)
    assert body == {
        "text": "a@b.c Bob",
        "language": "de",
        "score_threshold": 0.5,
        "entities": ["EMAIL_ADDRESS"],
        "allow_list": ["x@y"],
        "allow_list_match": "exact",
    }


@respx.mock
async def test_retries_transient_then_succeeds() -> None:
    route = respx.post(f"{URL}/analyze").mock(
        side_effect=[httpx.Response(503), httpx.ConnectError("boom"), httpx.Response(200, json=[])]
    )
    assert await analyzer(max_retries=2).analyze("x", "en", OPTS) == []
    assert route.call_count == 3


@respx.mock
async def test_client_error_is_not_retried() -> None:
    route = respx.post(f"{URL}/analyze").respond(500, text="No matching recognizers for de")
    with pytest.raises(AnalyzeError, match="500"):
        await analyzer().analyze("x", "de", OPTS)
    assert route.call_count == 1


def test_merge_keeps_max_score_per_span() -> None:
    en = [Detection(entity_type="PERSON", start=0, end=3, score=0.6)]
    de = [
        Detection(entity_type="PERSON", start=0, end=3, score=0.85),
        Detection(entity_type="LOCATION", start=4, end=10, score=0.7),
    ]
    merged = merge_detections([en, de])
    assert [(d.entity_type, d.score) for d in merged] == [("PERSON", 0.85), ("LOCATION", 0.7)]


class CountingAnalyzer:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail = fail

    async def analyze(self, text: str, language: str, options: AnalyzeOptions) -> list[Detection]:
        self.calls.append((text, language))
        await asyncio.sleep(0.01)
        if self.fail:
            raise AnalyzeError("nope")
        return [Detection(entity_type=language.upper(), start=0, end=1, score=0.9)]


async def test_service_caches_and_coalesces() -> None:
    fake = CountingAnalyzer()
    svc = AnalysisService(fake, cache_size=10)
    opts = AnalyzeOptions(languages=("en", "de"), entities=None, score_threshold=0.5, allow_list=())
    results: Sequence[list[Detection]] = await asyncio.gather(
        *(svc.analyze("same", opts) for _ in range(5))
    )
    assert all(len(r) == 2 for r in results)
    assert sorted(fake.calls) == [("same", "de"), ("same", "en")]


async def test_service_does_not_cache_failures() -> None:
    fake = CountingAnalyzer(fail=True)
    svc = AnalysisService(fake, cache_size=10)
    for _ in range(2):
        with pytest.raises(AnalyzeError):
            await svc.analyze("x", OPTS)
    assert len(fake.calls) == 2


async def test_service_lru_eviction() -> None:
    fake = CountingAnalyzer()
    svc = AnalysisService(fake, cache_size=1)
    await svc.analyze("a", OPTS)
    await svc.analyze("b", OPTS)
    await svc.analyze("a", OPTS)
    assert [c[0] for c in fake.calls] == ["a", "b", "a"]


class FixedAnalyzer:
    def __init__(self, detections: list[Detection]) -> None:
        self.detections = detections

    async def analyze(self, text: str, language: str, options: AnalyzeOptions) -> list[Detection]:
        return list(self.detections)


async def test_entity_match_drops_detections_of_the_wrong_shape() -> None:
    text = 'schema "public_44a6cff4" owned by Erika Mustermann, mail e1@example.com'
    spans = {
        "PERSON": ["public_44a6cff4", "Erika Mustermann"],
        "EMAIL_ADDRESS": ["e1@example.com"],
    }
    detections = [
        Detection(entity_type=entity, start=text.index(s), end=text.index(s) + len(s), score=0.85)
        for entity, found in spans.items()
        for s in found
    ]
    svc = AnalysisService(FixedAnalyzer(detections), cache_size=10)
    name = r"[^\W\d_]+(?:[ '.-]+[^\W\d_]+)+"
    opts = AnalyzeOptions(
        languages=("en",),
        entities=None,
        score_threshold=0.5,
        allow_list=(),
        entity_match=(("PERSON", name),),
    )

    kept = await svc.analyze(text, opts)

    assert [text[d.start : d.end] for d in kept] == ["Erika Mustermann", "e1@example.com"]
    # Without the option nothing is filtered, and the two do not share a cache entry.
    assert len(await svc.analyze(text, OPTS)) == 3

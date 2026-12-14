"""PII analysis via the Presidio analyzer REST API, with per-run caching and language merge."""

from __future__ import annotations

import asyncio
import re
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from typing import Any, Protocol, cast

import httpx
from pydantic import BaseModel, ConfigDict
from tenacity import AsyncRetrying, retry_if_exception, stop_after_attempt, wait_exponential_jitter

from pii_loki_checker.config import PresidioConfig, TargetConfig
from pii_loki_checker.models import Detection


class AnalyzeError(RuntimeError):
    pass


class AnalyzeOptions(BaseModel):
    """Per-target analysis options (hashable so it can be part of a cache key)."""

    model_config = ConfigDict(frozen=True)

    languages: tuple[str, ...]
    entities: tuple[str, ...] | None
    score_threshold: float
    allow_list: tuple[str, ...]
    entity_match: tuple[tuple[str, str], ...] = ()

    @classmethod
    def for_target(cls, target: TargetConfig) -> AnalyzeOptions:
        return cls(
            languages=tuple(target.languages),
            entities=tuple(target.entities) if target.entities else None,
            score_threshold=target.score_threshold,
            allow_list=tuple(target.allow_list),
            entity_match=tuple(sorted(target.entity_match.items())),
        )


class Analyzer(Protocol):
    """Detects PII in a single text for a single language."""

    async def analyze(
        self, text: str, language: str, options: AnalyzeOptions
    ) -> list[Detection]: ...


def build_http_client(cfg: PresidioConfig) -> httpx.AsyncClient:
    limits = httpx.Limits(
        max_connections=cfg.concurrency, max_keepalive_connections=cfg.concurrency
    )
    return httpx.AsyncClient(base_url=cfg.url, timeout=cfg.timeout.total_seconds(), limits=limits)


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, httpx.TransportError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in {429, 502, 503, 504}
    return False


class PresidioHttpAnalyzer:
    """Calls ``POST /analyze`` on a Presidio analyzer service."""

    def __init__(self, http: httpx.AsyncClient, cfg: PresidioConfig) -> None:
        self._http = http
        self._cfg = cfg
        self._semaphore = asyncio.Semaphore(cfg.concurrency)

    async def analyze(self, text: str, language: str, options: AnalyzeOptions) -> list[Detection]:
        body: dict[str, Any] = {
            "text": text,
            "language": language,
            "score_threshold": options.score_threshold,
        }
        if options.entities:
            body["entities"] = list(options.entities)
        if options.allow_list:
            body["allow_list"] = list(options.allow_list)
            body["allow_list_match"] = "exact"

        retrying = AsyncRetrying(
            stop=stop_after_attempt(self._cfg.max_retries + 1),
            wait=wait_exponential_jitter(multiplier=0.2, max=5),
            retry=retry_if_exception(_is_retryable),
            reraise=True,
        )
        payload: Any = None
        try:
            async with self._semaphore:
                async for attempt in retrying:
                    with attempt:
                        resp = await self._http.post("/analyze", json=body)
                        resp.raise_for_status()
                        payload = resp.json()
        except httpx.HTTPStatusError as exc:
            raise AnalyzeError(
                f"Presidio returned {exc.response.status_code} for language={language!r}: "
                f"{exc.response.text[:300]}"
            ) from exc
        except httpx.HTTPError as exc:
            raise AnalyzeError(f"Presidio request failed: {exc!r}") from exc

        return [
            Detection(
                entity_type=str(item["entity_type"]),
                start=int(item["start"]),
                end=int(item["end"]),
                score=float(item["score"]),
            )
            for item in cast("list[dict[str, Any]]", payload)
            if float(item["score"]) >= options.score_threshold
        ]


def merge_detections(results: Iterable[Sequence[Detection]]) -> list[Detection]:
    """Merge detections from several languages: identical spans keep their highest score."""
    best: dict[tuple[str, int, int], Detection] = {}
    for detections in results:
        for d in detections:
            key = (d.entity_type, d.start, d.end)
            if key not in best or d.score > best[key].score:
                best[key] = d
    return sorted(best.values(), key=lambda d: (d.start, d.end, d.entity_type))


def filter_by_entity_match(
    text: str, detections: Sequence[Detection], entity_match: Sequence[tuple[str, str]]
) -> list[Detection]:
    """Drop detections whose text does not fully match the regex set for their entity type."""
    if not entity_match:
        return list(detections)
    patterns = {entity: re.compile(pattern) for entity, pattern in entity_match}
    return [
        d
        for d in detections
        if (pattern := patterns.get(d.entity_type)) is None
        or pattern.fullmatch(text[d.start : d.end])
    ]


class AnalysisService:
    """Multi-language analysis with an in-run LRU cache and in-flight request coalescing.

    The same text (e.g. a repeated log line or structured-metadata value) is analyzed once
    per run; concurrent requests for the same text share one future.
    """

    def __init__(self, analyzer: Analyzer, cache_size: int) -> None:
        self._analyzer = analyzer
        self._cache_size = cache_size
        self._cache: OrderedDict[tuple[AnalyzeOptions, str], asyncio.Future[list[Detection]]] = (
            OrderedDict()
        )
        self.calls = 0

    async def analyze(self, text: str, options: AnalyzeOptions) -> list[Detection]:
        if self._cache_size == 0:
            return await self._analyze_all(text, options)

        key = (options, text)
        future = self._cache.get(key)
        if future is not None:
            self._cache.move_to_end(key)
            return await asyncio.shield(future)

        future = asyncio.get_running_loop().create_future()
        self._cache[key] = future
        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)
        try:
            result = await self._analyze_all(text, options)
        except BaseException as exc:
            # Don't cache failures; let waiters see the error and later calls retry.
            self._cache.pop(key, None)
            future.set_exception(exc)
            future.exception()  # mark retrieved so asyncio doesn't warn
            raise
        future.set_result(result)
        return result

    async def _analyze_all(self, text: str, options: AnalyzeOptions) -> list[Detection]:
        self.calls += len(options.languages)
        results = await asyncio.gather(
            *(self._analyzer.analyze(text, lang, options) for lang in options.languages)
        )
        return filter_by_entity_match(text, merge_detections(results), options.entity_match)

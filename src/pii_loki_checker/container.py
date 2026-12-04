"""Dependency-injection wiring (that-depends).

``settings`` and ``run_options`` are placeholders that the CLI (or a test) overrides before
resolving anything. Every other provider can be overridden in tests too, e.g. swap
``analyzer`` for a fake or ``clock`` for a fixed time.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
from that_depends import BaseContainer, providers

from pii_loki_checker import analyzer as analyzer_mod
from pii_loki_checker import loki as loki_mod
from pii_loki_checker.config import LokiConfig, PresidioConfig, Settings
from pii_loki_checker.runner import Clock, Runner, RunOptions
from pii_loki_checker.sinks import build_sinks


def _unset() -> object:
    raise RuntimeError("provider must be overridden before use (see cli.py)")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _clock() -> Clock:
    return _utc_now


async def _loki_http(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    cfg: LokiConfig = settings.loki
    async with loki_mod.build_http_client(cfg) as client:
        yield client


async def _presidio_http(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    cfg: PresidioConfig = settings.presidio
    async with analyzer_mod.build_http_client(cfg) as client:
        yield client


class Container(BaseContainer):
    settings: providers.Singleton[Settings] = providers.Singleton(_unset)  # type: ignore[arg-type]
    run_options: providers.Singleton[RunOptions] = providers.Singleton(_unset)  # type: ignore[arg-type]
    clock = providers.Singleton(_clock)

    loki_http = providers.Resource(_loki_http, settings.cast)
    presidio_http = providers.Resource(_presidio_http, settings.cast)

    loki_client = providers.Singleton(
        loki_mod.LokiClient, http=loki_http.cast, cfg=settings.cast.loki
    )
    analyzer = providers.Singleton(
        analyzer_mod.PresidioHttpAnalyzer, http=presidio_http.cast, cfg=settings.cast.presidio
    )
    analysis = providers.Singleton(
        analyzer_mod.AnalysisService,
        analyzer=analyzer.cast,
        cache_size=settings.cast.presidio.cache_size,
    )
    sinks = providers.Singleton(
        build_sinks, settings=settings.cast, dry_run=run_options.cast.dry_run
    )
    runner = providers.Factory(
        Runner,
        settings=settings.cast,
        options=run_options.cast,
        loki=loki_client.cast,
        analysis=analysis.cast,
        sinks=sinks.cast,
        clock=clock.cast,
    )

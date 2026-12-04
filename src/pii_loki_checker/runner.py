"""Orchestrates one run: for each target stream Loki → extract → analyze → sinks."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from contextlib import aclosing
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pii_loki_checker.aggregate import FindingAggregator
from pii_loki_checker.analyzer import AnalysisService, AnalyzeError, AnalyzeOptions
from pii_loki_checker.config import Settings, TargetConfig
from pii_loki_checker.extract import extract_texts
from pii_loki_checker.loki import LokiClient
from pii_loki_checker.models import LogEntry, RunSummary, TargetStats, TimeWindow
from pii_loki_checker.sinks import FindingSink

log = logging.getLogger(__name__)

type Clock = Callable[[], datetime]


class RunOptions(BaseModel):
    """Per-invocation options coming from the CLI."""

    model_config = ConfigDict(frozen=True)

    window: TimeWindow
    targets: tuple[str, ...] = ()  # empty = all
    dry_run: bool = False


class Runner:
    def __init__(
        self,
        settings: Settings,
        options: RunOptions,
        loki: LokiClient,
        analysis: AnalysisService,
        sinks: Sequence[FindingSink],
        clock: Clock,
    ) -> None:
        self._settings = settings
        self._options = options
        self._loki = loki
        self._analysis = analysis
        self._sinks = sinks
        self._clock = clock
        key = settings.hash_key.get_secret_value().encode() if settings.hash_key else None
        self._aggregator = FindingAggregator(key, settings.max_excerpt_chars)
        # Bound the number of lines in flight so memory stays flat for big windows.
        self._in_flight = asyncio.Semaphore(settings.presidio.concurrency * 4)

    def selected_targets(self) -> list[TargetConfig]:
        wanted = set(self._options.targets)
        if not wanted:
            return list(self._settings.targets)
        known = {t.name for t in self._settings.targets}
        if unknown := wanted - known:
            raise ValueError(f"unknown target(s): {sorted(unknown)}; known: {sorted(known)}")
        return [t for t in self._settings.targets if t.name in wanted]

    async def run(self) -> RunSummary:
        started = self._clock()
        window = self._options.window
        stats: list[TargetStats] = []
        for target in self.selected_targets():
            log.info("scanning target=%s window=[%s, %s)", target.name, window.start, window.end)
            stats.append(await self._scan_target(target, window))

        summary = RunSummary(
            window=window,
            started_at=started,
            finished_at=self._clock(),
            targets=stats,
            unique_findings=len(self._aggregator),
        )
        findings = self._aggregator.findings()
        for sink in self._sinks:
            try:
                await asyncio.to_thread(sink.finish, summary, findings)
            except Exception:
                log.exception("sink %s failed", type(sink).__name__)
                raise
        return summary

    async def _scan_target(self, target: TargetConfig, window: TimeWindow) -> TargetStats:
        stats = TargetStats(target=target.name)
        options = AnalyzeOptions.for_target(target)
        try:
            entries = self._loki.iter_entries(
                target.query,
                window,
                structured_metadata_keys=target.scan.structured_metadata.keys,
            )
            async with asyncio.TaskGroup() as tg, aclosing(entries):
                async for entry in entries:
                    if target.max_lines is not None and stats.lines_scanned >= target.max_lines:
                        stats.max_lines_reached = True
                        log.warning("target=%s hit max_lines=%d", target.name, target.max_lines)
                        break
                    stats.lines_scanned += 1
                    await self._in_flight.acquire()
                    tg.create_task(self._process_entry(target, options, entry, stats))
        except Exception as exc:
            log.exception("target=%s failed", target.name)
            stats.failed = True
            stats.error = _describe(exc)
        return stats

    async def _process_entry(
        self,
        target: TargetConfig,
        options: AnalyzeOptions,
        entry: LogEntry,
        stats: TargetStats,
    ) -> None:
        try:
            extraction = extract_texts(entry, target.scan)
            if extraction.json_parse_failed:
                stats.json_parse_failures += 1
            has_findings = False
            for scan_text in extraction.texts:
                stats.texts_analyzed += 1
                try:
                    detections = await self._analysis.analyze(scan_text.text, options)
                except AnalyzeError as exc:
                    stats.analyze_errors += 1
                    log.debug("analyze failed for target=%s: %s", target.name, exc)
                    continue
                if not detections:
                    continue
                has_findings = True
                stats.detections += len(detections)
                self._aggregator.add(target.name, entry, scan_text, detections)
                for sink in self._sinks:
                    sink.record_detections(target, entry, scan_text.field, detections)
            if has_findings:
                stats.lines_with_findings += 1
            for sink in self._sinks:
                sink.record_line(target, entry, has_findings)
        finally:
            self._in_flight.release()


def _describe(exc: BaseException) -> str:
    if isinstance(exc, BaseExceptionGroup):
        inner: list[BaseException] = list(exc.exceptions)  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]
        return "; ".join(_describe(e) for e in inner)
    return f"{type(exc).__name__}: {exc}"

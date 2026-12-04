"""Aggregate detections into one finding per (target, stream, field, unique text)."""

from __future__ import annotations

from collections.abc import Sequence

from pii_loki_checker.masking import mask, text_hash
from pii_loki_checker.models import Detection, Finding, LogEntry, ScanText

type _Key = tuple[str, tuple[tuple[str, str], ...], str, str]


class FindingAggregator:
    def __init__(self, hash_key: bytes | None, max_excerpt_chars: int) -> None:
        self._hash_key = hash_key
        self._max_excerpt_chars = max_excerpt_chars
        self._findings: dict[_Key, Finding] = {}

    def add(
        self,
        target: str,
        entry: LogEntry,
        scan_text: ScanText,
        detections: Sequence[Detection],
    ) -> None:
        digest = text_hash(scan_text.text, self._hash_key)
        key: _Key = (target, tuple(sorted(entry.stream.items())), scan_text.field, digest)
        existing = self._findings.get(key)
        if existing is not None:
            existing.occurrences += 1
            existing.first_seen_ns = min(existing.first_seen_ns, entry.ts_ns)
            existing.last_seen_ns = max(existing.last_seen_ns, entry.ts_ns)
            return
        self._findings[key] = Finding(
            target=target,
            stream=dict(entry.stream),
            field=scan_text.field,
            text_hash=digest,
            masked_excerpt=mask(scan_text.text, detections, self._max_excerpt_chars),
            detections=list(detections),
            first_seen_ns=entry.ts_ns,
            last_seen_ns=entry.ts_ns,
        )

    def findings(self) -> list[Finding]:
        return sorted(self._findings.values(), key=lambda f: (f.target, f.first_seen_ns, f.field))

    def __len__(self) -> int:
        return len(self._findings)

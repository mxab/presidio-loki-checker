"""Masking and hashing so that findings never carry raw PII."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence

from pii_loki_checker.models import Detection


def mask(text: str, detections: Sequence[Detection], max_chars: int = 500) -> str:
    """Replace every detected span with ``<ENTITY_TYPE>``.

    Overlapping spans are merged; the merged span is labelled with the highest-scoring entity.
    The result is truncated *after* masking so a cut never reveals part of a span.
    """
    spans = _merge_spans(text, detections)
    out: list[str] = []
    pos = 0
    for start, end, entity in spans:
        out.append(text[pos:start])
        out.append(f"<{entity}>")
        pos = end
    out.append(text[pos:])
    masked = "".join(out)
    if len(masked) > max_chars:
        masked = masked[: max_chars - 1] + "…"
    return masked


def _merge_spans(text: str, detections: Sequence[Detection]) -> list[tuple[int, int, str]]:
    ordered = sorted(
        (d for d in detections if 0 <= d.start < d.end),
        key=lambda d: (d.start, -d.end),
    )
    merged: list[tuple[int, int, str, float]] = []
    for d in ordered:
        end = min(d.end, len(text))
        if merged and d.start < merged[-1][1]:
            m_start, m_end, m_entity, m_score = merged[-1]
            entity, score = (d.entity_type, d.score) if d.score > m_score else (m_entity, m_score)
            merged[-1] = (m_start, max(m_end, end), entity, score)
        else:
            merged.append((d.start, end, d.entity_type, d.score))
    return [(s, e, ent) for s, e, ent, _ in merged]


def text_hash(text: str, key: bytes | None) -> str:
    """HMAC-SHA256 when a key is configured (resists brute-forcing short lines), else SHA-256."""
    data = text.encode()
    if key:
        digest = hmac.new(key, data, hashlib.sha256).hexdigest()
        return f"hmac-sha256:{digest[:32]}"
    return f"sha256:{hashlib.sha256(data).hexdigest()[:32]}"

"""Turn a log entry into the texts that get analyzed, according to a target's scan config."""

from __future__ import annotations

import json
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import Any, NamedTuple, cast

from pii_loki_checker.config import ScanConfig, StructuredMetadataScan
from pii_loki_checker.models import LogEntry, ScanText


class Extraction(NamedTuple):
    texts: list[ScanText]
    json_parse_failed: bool


def extract_texts(entry: LogEntry, scan: ScanConfig) -> Extraction:
    texts: list[ScanText] = []
    json_failed = False

    if scan.line.mode == "raw":
        texts.append(ScanText(field="line", text=entry.line))
    else:
        parsed = _parse_json_object(entry.line)
        if parsed is None:
            json_failed = True
            texts.append(ScanText(field="line", text=entry.line))
        elif scan.line.json_fields:
            for path in scan.line.json_fields:
                value = _get_path(parsed, path)
                if value is not None:
                    texts.extend(
                        ScanText(field=f"line.{p}", text=t) for p, t in _leaves(value, path)
                    )
        else:
            texts.extend(ScanText(field=f"line.{p}", text=t) for p, t in _leaves(parsed, ""))

    if scan.structured_metadata.enabled:
        for key, value in sorted(entry.structured_metadata.items()):
            if value and _sm_selected(key, scan.structured_metadata):
                texts.append(ScanText(field=f"sm.{key}", text=value))

    return Extraction([t for t in texts if t.text.strip()], json_failed)


def _parse_json_object(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except ValueError:
        return None
    return cast("dict[str, Any]", value) if isinstance(value, dict) else None


def _get_path(obj: dict[str, Any], path: str) -> object | None:
    # Prefer a literal key (e.g. "user.email" as one key), then walk dotted segments.
    if path in obj:
        return obj[path]
    current: Any = obj
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = cast("dict[str, Any]", current)[part]
    return cast("object", current)


def _leaves(value: object, prefix: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for k, v in cast("dict[str, Any]", value).items():
            yield from _leaves(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(cast("list[Any]", value)):
            yield from _leaves(v, f"{prefix}[{i}]")
    elif isinstance(value, str):
        yield prefix, value
    elif isinstance(value, int | float) and not isinstance(value, bool):
        # Numbers can be PII too (phone numbers, card numbers logged as ints).
        yield prefix, str(value)


def _sm_selected(key: str, cfg: StructuredMetadataScan) -> bool:
    if not any(fnmatchcase(key, pat) for pat in cfg.include):
        return False
    return not any(fnmatchcase(key, pat) for pat in cfg.exclude)

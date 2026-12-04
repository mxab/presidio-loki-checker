import json

from pii_loki_checker.config import LineScan, ScanConfig, StructuredMetadataScan
from pii_loki_checker.extract import extract_texts
from pii_loki_checker.models import LogEntry


def entry(line: str, sm: dict[str, str] | None = None) -> LogEntry:
    return LogEntry(ts_ns=1, line=line, stream={"app": "a"}, structured_metadata=sm or {})


def fields(scan: ScanConfig, e: LogEntry) -> dict[str, str]:
    return {t.field: t.text for t in extract_texts(e, scan).texts}


def test_raw_line_and_structured_metadata_with_excludes() -> None:
    e = entry("hello", {"user_email": "a@b.c", "trace_id": "abc", "service_name": "x"})
    assert fields(ScanConfig(), e) == {"line": "hello", "sm.user_email": "a@b.c"}


def test_structured_metadata_disabled() -> None:
    scan = ScanConfig(structured_metadata=StructuredMetadataScan(enabled=False))
    assert fields(scan, entry("hello", {"user_email": "a@b.c"})) == {"line": "hello"}


def test_structured_metadata_include_globs() -> None:
    scan = ScanConfig(structured_metadata=StructuredMetadataScan(include=["user_*"], exclude=[]))
    e = entry("x", {"user_email": "a", "other": "b"})
    assert fields(scan, e) == {"line": "x", "sm.user_email": "a"}


def test_json_selected_fields() -> None:
    scan = ScanConfig(line=LineScan(mode="json", json_fields=["msg", "user.email", "missing"]))
    line = json.dumps({"msg": "hi", "user": {"email": "a@b.c", "id": 5}, "level": "info"})
    assert fields(scan, entry(line)) == {"line.msg": "hi", "line.user.email": "a@b.c"}


def test_json_all_leaves_including_numbers_and_lists() -> None:
    scan = ScanConfig(line=LineScan(mode="json"))
    line = json.dumps({"a": "x", "n": 123, "b": [{"c": "y"}], "flag": True, "empty": " "})
    assert fields(scan, entry(line)) == {"line.a": "x", "line.n": "123", "line.b[0].c": "y"}


def test_json_literal_dotted_key() -> None:
    scan = ScanConfig(line=LineScan(mode="json", json_fields=["user.email"]))
    assert fields(scan, entry(json.dumps({"user.email": "a@b.c"}))) == {"line.user.email": "a@b.c"}


def test_json_parse_failure_falls_back_to_raw() -> None:
    scan = ScanConfig(line=LineScan(mode="json"))
    result = extract_texts(entry("not json"), scan)
    assert result.json_parse_failed
    assert [t.field for t in result.texts] == ["line"]
    assert extract_texts(entry("[1,2]"), scan).json_parse_failed

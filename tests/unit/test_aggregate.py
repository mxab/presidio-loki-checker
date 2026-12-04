from pii_loki_checker.aggregate import FindingAggregator
from pii_loki_checker.models import Detection, LogEntry, ScanText

DET = [Detection(entity_type="EMAIL_ADDRESS", start=0, end=7, score=1.0)]


def test_aggregates_occurrences_per_stream_and_text() -> None:
    agg = FindingAggregator(hash_key=b"k", max_excerpt_chars=100)
    st = ScanText(field="line", text="a@b.com hi")
    for ts in (30, 10, 20):
        agg.add("t", LogEntry(ts_ns=ts, line=st.text, stream={"app": "x"}), st, DET)
    agg.add("t", LogEntry(ts_ns=5, line=st.text, stream={"app": "y"}), st, DET)

    findings = agg.findings()
    assert len(findings) == 2
    x = next(f for f in findings if f.stream == {"app": "x"})
    assert (x.occurrences, x.first_seen_ns, x.last_seen_ns) == (3, 10, 30)
    assert x.masked_excerpt == "<EMAIL_ADDRESS> hi"
    assert "a@b.com" not in x.model_dump_json()


def test_loki_selector_escapes() -> None:
    agg = FindingAggregator(hash_key=None, max_excerpt_chars=100)
    st = ScanText(field="line", text="a@b.com")
    agg.add("t", LogEntry(ts_ns=1, line="x", stream={"b": 'q"uote', "a": "back\\slash"}), st, DET)
    [f] = agg.findings()
    assert f.loki_selector == '{a="back\\\\slash", b="q\\"uote"}'

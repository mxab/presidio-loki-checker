from pii_loki_checker.masking import mask, text_hash
from pii_loki_checker.models import Detection


def d(entity: str, start: int, end: int, score: float = 0.9) -> Detection:
    return Detection(entity_type=entity, start=start, end=end, score=score)


def test_mask_replaces_spans() -> None:
    text = "mail alice@example.com now"
    assert mask(text, [d("EMAIL_ADDRESS", 5, 22)]) == "mail <EMAIL_ADDRESS> now"


def test_mask_merges_overlaps_keeping_best_entity() -> None:
    text = "call +49 30 1234567 ok"
    dets = [d("PHONE_NUMBER", 5, 19, 0.75), d("DE_ID", 9, 19, 0.4), d("URL", 9, 12, 0.95)]
    assert mask(text, dets) == "call <URL> ok"


def test_mask_truncates_after_masking() -> None:
    text = "x" * 10 + "secret@example.com" + "y" * 100
    out = mask(text, [d("EMAIL_ADDRESS", 10, 28)], max_chars=30)
    assert "secret" not in out
    assert len(out) == 30
    assert out.endswith("…")


def test_mask_ignores_invalid_spans() -> None:
    assert mask("abc", [d("X", 2, 1), d("Y", 1, 99)]) == "a<Y>"


def test_text_hash_hmac_vs_plain() -> None:
    plain = text_hash("hello", None)
    keyed = text_hash("hello", b"k")
    assert plain.startswith("sha256:")
    assert keyed.startswith("hmac-sha256:")
    assert keyed != text_hash("hello", b"other")
    assert plain == text_hash("hello", None)

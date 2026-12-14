from pathlib import Path

import pytest
from pydantic import ValidationError

from pii_loki_checker.config import BasicAuth, BearerAuth, OtlpSinkConfig, load_settings

BASE = """
loki:
  url: http://loki:3100/
  auth: {type: basic, username: u, password: p}
targets:
  - name: app
    query: '{app="x"}'
sinks:
  - type: stdout_json
  - type: otlp
    endpoint: http://alloy:4317
"""


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "c.yaml"
    p.write_text(text)
    return p


def test_load_yaml_defaults(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, BASE))
    assert s.loki.url == "http://loki:3100"
    assert isinstance(s.loki.auth, BasicAuth)
    assert s.targets[0].languages == ["en", "de"]
    assert s.targets[0].scan.structured_metadata.enabled
    assert isinstance(s.sinks[1], OtlpSinkConfig)
    assert s.sinks[1].signals == ["metrics", "logs"]
    assert s.lag.total_seconds() == 300


def test_env_overrides_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PII_LOKI__AUTH__PASSWORD", "from-env")
    monkeypatch.setenv("PII_HASH_KEY", "secret")
    monkeypatch.setenv("PII_LAG", "10m")
    s = load_settings(write(tmp_path, BASE))
    assert isinstance(s.loki.auth, BasicAuth)
    assert s.loki.auth.password.get_secret_value() == "from-env"
    assert s.hash_key is not None
    assert s.lag.total_seconds() == 600


def test_bearer_token_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = BASE.replace("auth: {type: basic, username: u, password: p}", "auth: {type: bearer}")
    monkeypatch.setenv("PII_LOKI__AUTH__TOKEN", "glsa_x")
    s = load_settings(write(tmp_path, text))
    assert isinstance(s.loki.auth, BearerAuth)
    assert s.loki.auth.token.get_secret_value() == "glsa_x"


def test_rejects_duplicate_targets(tmp_path: Path) -> None:
    text = BASE.replace("sinks:", "  - name: app\n    query: '{app=\"y\"}'\nsinks:")
    with pytest.raises(ValidationError, match="duplicate target"):
        load_settings(write(tmp_path, text))


def test_rejects_unknown_keys(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        load_settings(write(tmp_path, BASE + "bogus: 1\n"))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_settings(tmp_path / "nope.yaml")


def test_example_config_is_valid() -> None:
    s = load_settings(Path(__file__).parents[2] / "config.example.yaml")
    assert [t.name for t in s.targets] == ["shop", "billing", "checkout"]
    assert s.targets[0].entities is not None
    assert "DATE_TIME" not in s.targets[0].entities


def test_otel_example_config_is_valid() -> None:
    s = load_settings(Path(__file__).parents[2] / "config.otel.example.yaml")
    assert s.metric_label_prefix == "log_"
    [target] = s.targets
    assert target.name == "otel-services"
    assert target.metric_labels == [
        "service_name",
        "service_namespace",
        "deployment_environment_name",
    ]
    assert target.scan.field_as_metric_label


def test_metric_label_prefix(tmp_path: Path) -> None:
    assert load_settings(write(tmp_path, BASE)).metric_label_prefix == ""
    s = load_settings(write(tmp_path, BASE + "metric_label_prefix: log_\n"))
    assert s.metric_label_prefix == "log_"


@pytest.mark.parametrize("prefix", ["log-", "1log_", "__log_", "log."])
def test_metric_label_prefix_must_be_a_valid_label_start(tmp_path: Path, prefix: str) -> None:
    with pytest.raises(ValidationError):
        load_settings(write(tmp_path, BASE + f"metric_label_prefix: '{prefix}'\n"))


def test_loki_tls_from_yaml_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PII_LOKI__TLS__SERVER_NAME", "loki.internal")
    text = BASE.replace(
        "targets:",
        "  tls: {ca_file: /s/ca.pem, cert_file: /s/cert.pem, key_file: /s/key.pem}\ntargets:",
        1,
    )
    s = load_settings(write(tmp_path, text))
    assert s.loki.tls.cert_file == Path("/s/cert.pem")
    assert s.loki.tls.key_file == Path("/s/key.pem")
    assert s.loki.tls.ca_file == Path("/s/ca.pem")
    assert s.loki.tls.server_name == "loki.internal"


def test_loki_tls_cert_requires_key(tmp_path: Path) -> None:
    text = BASE.replace("targets:", "  tls: {cert_file: /s/cert.pem}\ntargets:", 1)
    with pytest.raises(ValidationError, match="cert_file and key_file"):
        load_settings(write(tmp_path, text))


def _with_entity_match(value: str) -> str:
    return BASE.replace("sinks:", f"    entity_match: {value}\nsinks:", 1)


def test_entity_match_from_yaml(tmp_path: Path) -> None:
    text = _with_entity_match("{PERSON: '[^\\W\\d_]+( [^\\W\\d_]+)+'}")
    s = load_settings(write(tmp_path, text))
    assert s.targets[0].entity_match == {"PERSON": r"[^\W\d_]+( [^\W\d_]+)+"}


def test_entity_match_rejects_an_invalid_regex(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="not a valid regex"):
        load_settings(write(tmp_path, _with_entity_match("{PERSON: '('}")))

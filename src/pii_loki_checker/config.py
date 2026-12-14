"""Configuration: YAML file + ``PII_*`` environment overrides, validated by pydantic."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

from pii_loki_checker.durations import Duration


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Loki -----------------------------------------------------------------------------------


class NoAuth(_Strict):
    type: Literal["none"] = "none"


class BasicAuth(_Strict):
    type: Literal["basic"] = "basic"
    username: str
    password: SecretStr


class BearerAuth(_Strict):
    """Bearer token, e.g. a Grafana service-account token for the datasource proxy."""

    type: Literal["bearer"] = "bearer"
    token: SecretStr


Auth = Annotated[NoAuth | BasicAuth | BearerAuth, Field(discriminator="type")]


class LokiTlsConfig(_Strict):
    """TLS settings for the Loki connection, including a client certificate for mTLS."""

    ca_file: Path | None = Field(
        default=None, description="PEM CA bundle to verify the server with (default: system CAs)"
    )
    cert_file: Path | None = Field(default=None, description="PEM client certificate (mTLS)")
    key_file: Path | None = Field(default=None, description="PEM private key for cert_file")
    server_name: str | None = Field(
        default=None,
        description=(
            "Name to send as SNI and to verify the server certificate against, for when "
            "`url` holds an IP address or a service-discovery name the certificate does not cover"
        ),
    )

    @model_validator(mode="after")
    def _cert_and_key_together(self) -> LokiTlsConfig:
        if (self.cert_file is None) != (self.key_file is None):
            raise ValueError("cert_file and key_file must be set together")
        return self


class LokiConfig(_Strict):
    url: str = Field(
        description=(
            "Base URL. Either Loki itself (https://loki.example) or the Grafana datasource "
            "proxy (https://grafana.example/api/datasources/proxy/uid/<loki-uid>)."
        )
    )
    auth: Auth = Field(default_factory=NoAuth)
    tenant_id: str | None = Field(default=None, description="Sent as X-Scope-OrgID")
    timeout: Duration = timedelta(seconds=60)
    page_size: int = Field(default=5000, ge=1, le=100_000)
    verify_tls: bool = True
    tls: LokiTlsConfig = Field(default_factory=LokiTlsConfig)
    max_retries: int = Field(default=3, ge=0)

    @field_validator("url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")


# --- Presidio -------------------------------------------------------------------------------


class PresidioConfig(_Strict):
    url: str = "http://localhost:5002"
    timeout: Duration = timedelta(seconds=10)
    concurrency: int = Field(default=32, ge=1, description="Max in-flight /analyze requests")
    max_retries: int = Field(default=3, ge=0)
    cache_size: int = Field(
        default=200_000, ge=0, description="Max unique texts cached per run (0 disables)"
    )

    @field_validator("url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")


# --- Targets --------------------------------------------------------------------------------


class LineScan(_Strict):
    mode: Literal["raw", "json"] = "raw"
    json_fields: list[str] = Field(
        default_factory=list[str],
        description="Dotted paths to scan in json mode; empty = every string leaf",
    )


class StructuredMetadataScan(_Strict):
    enabled: bool = True
    include: list[str] = Field(default_factory=lambda: ["*"])
    exclude: list[str] = Field(
        default_factory=lambda: [
            "trace_id",
            "span_id",
            "trace_flags",
            "service_*",
            "detected_level",
            "severity_*",
            "scope_*",
            "telemetry_*",
        ]
    )
    keys: list[str] = Field(
        default_factory=list[str],
        description=(
            "Fallback when Loki does not categorize labels: which returned labels are "
            "structured metadata rather than stream labels."
        ),
    )


class ScanConfig(_Strict):
    line: LineScan = Field(default_factory=LineScan)
    structured_metadata: StructuredMetadataScan = Field(default_factory=StructuredMetadataScan)
    field_as_metric_label: bool = False


class TargetConfig(_Strict):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]+$")
    query: str = Field(description="LogQL log query, may contain pipeline stages")
    languages: list[str] = Field(default_factory=lambda: ["en", "de"], min_length=1)
    entities: list[str] | None = Field(default=None, description="None = all supported")
    score_threshold: float = Field(default=0.5, ge=0, le=1)
    allow_list: list[str] = Field(default_factory=list[str])
    entity_match: dict[str, str] = Field(
        default_factory=dict[str, str],
        description=(
            "Entity type -> regular expression the detected text has to match in full; "
            "detections of that type that do not match are dropped. For entity types found "
            "by NER (PERSON, LOCATION, ...), whose scores do not separate names from "
            "identifiers."
        ),
    )
    max_lines: int | None = Field(default=None, ge=1)
    metric_labels: list[str] = Field(
        default_factory=list[str], description="Stream labels copied onto metrics"
    )
    scan: ScanConfig = Field(default_factory=ScanConfig)

    @field_validator("entity_match")
    @classmethod
    def _entity_match_compiles(cls, v: dict[str, str]) -> dict[str, str]:
        for entity, pattern in v.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"entity_match[{entity!r}] is not a valid regex: {exc}") from exc
        return v


# --- Sinks ----------------------------------------------------------------------------------


class StdoutJsonSinkConfig(_Strict):
    type: Literal["stdout_json"] = "stdout_json"


class PushgatewaySinkConfig(_Strict):
    type: Literal["pushgateway"] = "pushgateway"
    url: str
    job: str = "pii-loki-checker"
    grouping_key: dict[str, str] = Field(default_factory=dict[str, str])
    username: str | None = None
    password: SecretStr | None = None


class OtlpSinkConfig(_Strict):
    type: Literal["otlp"] = "otlp"
    endpoint: str = "http://localhost:4317"
    insecure: bool = True
    headers: dict[str, str] = Field(default_factory=dict[str, str])
    signals: list[Literal["metrics", "logs"]] = Field(
        default_factory=lambda: ["metrics", "logs"],
        min_length=1,  # type: ignore[arg-type]
    )
    service_name: str = "pii-loki-checker"


SinkConfig = Annotated[
    StdoutJsonSinkConfig | PushgatewaySinkConfig | OtlpSinkConfig, Field(discriminator="type")
]


# --- Root -----------------------------------------------------------------------------------


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PII_",
        env_nested_delimiter="__",
        extra="forbid",
    )

    loki: LokiConfig
    presidio: PresidioConfig = Field(default_factory=PresidioConfig)
    targets: list[TargetConfig] = Field(min_length=1)
    sinks: list[SinkConfig] = Field(default_factory=lambda: [StdoutJsonSinkConfig()])
    window: str = "last-hour"
    lag: Duration = timedelta(minutes=5)
    hash_key: SecretStr | None = Field(
        default=None, description="HMAC key for text hashes (PII_HASH_KEY)"
    )
    fail_on_findings: bool = True
    max_excerpt_chars: int = Field(default=500, ge=20)
    metric_label_prefix: str = Field(
        default="",
        pattern=r"^([a-zA-Z_][a-zA-Z0-9_]*)?$",
        description=(
            "Prepended to every metric label taken from `metric_labels`, e.g. `log_` turns "
            "service_name into log_service_name so it can't be mistaken for (or collide with) "
            "the checker's own OTel resource labels"
        ),
    )

    @field_validator("metric_label_prefix")
    @classmethod
    def _prefix_not_reserved(cls, v: str) -> str:
        if v.startswith("__"):
            raise ValueError("labels starting with '__' are reserved by Prometheus")
        return v

    @model_validator(mode="before")
    @classmethod
    def _drop_extension_keys(cls, data: object) -> object:
        """Allow top-level ``x-*`` keys (YAML anchors/aliases) like in compose files."""
        if isinstance(data, dict):
            items = cast("dict[str, object]", data).items()
            return {k: v for k, v in items if not str(k).startswith("x-")}
        return data

    @model_validator(mode="after")
    def _unique_targets(self) -> Settings:
        names = [t.name for t in self.targets]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate target names: {sorted(dupes)}")
        return self

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Precedence: explicit init kwargs > environment > YAML file.
        return (
            init_settings,
            env_settings,
            YamlConfigSettingsSource(settings_cls),
        )


def load_settings(path: Path | None) -> Settings:
    """Load settings from an optional YAML file, overridable by ``PII_*`` env vars."""
    if path is not None and not path.is_file():
        raise FileNotFoundError(f"config file not found: {path}")

    class _FileSettings(Settings):
        model_config = SettingsConfigDict(yaml_file=path)

    return _FileSettings()  # pyright: ignore[reportCallIssue]

# pii-loki-checker

Scans log lines in **Grafana Loki** for personal data (PII) using
**[Microsoft Presidio](https://microsoft.github.io/presidio/)**. It runs once per time window,
for example hourly from a CronJob, and reports what it found as **metrics** and
**structured finding logs**. Raw PII never appears in its output.

```
            ┌──────────── per target ──────────────┐
 Loki  ──►  query_range (paged, streamed) ─► extract texts ─► Presidio /analyze (en, de, …)
                                              (line / json fields /       │  cached per run
                                               structured metadata)       ▼
                                                                   aggregate + mask
                                                                          │
                           stdout JSON ◄── sinks ──► Pushgateway / OTLP (metrics + logs)
```

## Quick start (local)

```sh
mise install            # python 3.13 + uv
mise run sync           # uv sync
mise run dev:up         # Presidio (en+de), Pushgateway, grafana/otel-lgtm (Loki, Prometheus, OTel Collector, Grafana)
mise run dev:seed       # push ~500 fake log lines (some with PII) into Loki
mise run check          # dry run: masked findings table in the terminal
```

`mise run dev:seed` also sends OTLP log records for a few OTel services to Loki.
`mise run check:otel` scans them with [`config.otel.example.yaml`](config.otel.example.yaml). It copies
`service_name`, `service_namespace` and `deployment_environment_name` onto the metrics as
`log_service_name` etc. (`metric_label_prefix: log_`), and
`field_as_metric_label` shows whether the PII was in the log body (`line`) or an attribute
(`sm.customer_email`).

The observability backends run in one [`grafana/otel-lgtm`](https://github.com/grafana/docker-otel-lgtm)
container. Its Loki and Prometheus configs are replaced with `dev/loki.yaml` and `dev/prometheus.yaml`.
Grafana runs at <http://localhost:3000> (`GRAFANA_PORT`). It has the provisioned dashboard
*PII in Logs*. The OTel Collector listens on `localhost:14317` (`OTLP_GRPC_PORT`), Loki on
`localhost:3100` and Prometheus on `localhost:9090`.

## CLI

```sh
pii-loki-checker run  -c config.yaml [--window last-hour|last-day|last:<dur>]
                      [--from ISO --to ISO] [--lag 5m] [-t TARGET ...]
                      [--dry-run] [--fail-on-findings/--no-fail-on-findings] [-v]
pii-loki-checker validate -c config.yaml   # print resolved settings (secrets redacted)
```

| exit code | meaning |
|---|---|
| 0 | run OK, no PII (or `--no-fail-on-findings`) |
| 1 | run OK, **PII found** |
| 2 | run failed (config error, Loki unreachable, a target failed, a sink failed) |

### Time windows

Windows are half-open (`[start, end)`) and aligned to UTC, so scheduled runs never overlap and
never leave gaps:

| spec | at 14:07 UTC with `lag: 5m` |
|---|---|
| `last-hour` | 13:00 – 14:00 |
| `last:15m` | 13:45 – 14:00 |
| `last-day` | yesterday 00:00 – 24:00 |

A slot only counts as complete once `end + lag <= now`, which gives late-arriving logs time to
be ingested. For example, `last-hour` run at 14:02 scans 12:00 – 13:00. Schedule hourly runs a
few minutes after the hour (`7 * * * *`). `--from/--to` override the preset.

## Configuration

See [`config.example.yaml`](config.example.yaml) for a complete example. The file is YAML,
validated with pydantic. Unknown keys are rejected; top-level `x-*` keys are allowed so you can
use YAML anchors. Any value can be overridden with `PII_*` env vars, using `__` for nesting:

```sh
PII_LOKI__AUTH__PASSWORD=…  PII_LOKI__AUTH__TOKEN=…  PII_PRESIDIO__URL=…  PII_HASH_KEY=…  PII_LAG=10m
```

**Loki access.** `url` can point at Loki itself or at Grafana's datasource proxy
(`https://grafana.example/api/datasources/proxy/uid/<loki-uid>`). `auth` is `none`,
`basic` (username/password), or `bearer` (e.g. a Grafana service-account token). `tenant_id`
is sent as `X-Scope-OrgID`. For a Loki behind mutual TLS, set `loki.tls.cert_file` and
`loki.tls.key_file` (client certificate), `loki.tls.ca_file` for a private CA, and
`loki.tls.server_name` when `url` is an IP or service-discovery address the server certificate
does not cover. `auth` and `tls` can be combined.

**Targets.** Each target is a named LogQL query with its own analysis settings:

| key | default | |
|---|---|---|
| `query` | – | LogQL log query; may contain pipeline stages |
| `languages` | `[en, de]` | analyzed once per language; same spans are merged, keeping the highest score |
| `entities` | all | Presidio entity types to look for |
| `score_threshold` | `0.5` | |
| `allow_list` | `[]` | known-safe values (exact match), e.g. `noreply@company.com` |
| `entity_match` | `{}` | entity type → regex the detected text must match in full, otherwise the detection is dropped (see Caveats) |
| `max_lines` | none | safety cap per run (sets `max_lines_reached`) |
| `metric_labels` | `[]` | stream labels copied onto metrics. Keep this small (cardinality) |
| `scan.line.mode` | `raw` | `raw` or `json` (`json_fields: [msg, user.email]`; empty = every string leaf; parse failures fall back to raw) |
| `scan.structured_metadata` | enabled | glob `include`/`exclude` (trace/span/service ids excluded by default) |
| `scan.field_as_metric_label` | `false` | adds the `field` label (`line`, `line.msg`, `sm.user_email`) to metrics |

**Preprocessing with LogQL.** You can also shape lines in the query itself, because Loki returns
the transformed line:
`{app="api"} | json | line_format "{{.msg}}"` scans only the message field.

**OTLP-ingested logs.** These have a clean body plus attributes stored as *structured
metadata*. The checker sends `X-Loki-Response-Encoding-Flags: categorize-labels`, so Loki returns
structured metadata separately from stream labels, and each key is scanned as its own text. If
Loki (or a proxy) ignores that header, list the metadata keys under
`scan.structured_metadata.keys` so they can be told apart from stream labels.

## Output

Findings are aggregated **per unique text per stream**. Repeated lines become one record with
`occurrences`, `first_seen`, and `last_seen`. A record never contains the raw text, only:

```json
{"event": "pii_finding", "target": "shop", "stream": {"app": "shop", "namespace": "prod"},
 "field": "line", "entity_types": ["EMAIL_ADDRESS", "IP_ADDRESS"],
 "masked_excerpt": "user login ok for <EMAIL_ADDRESS> from <IP_ADDRESS>",
 "detections": [{"entity_type": "EMAIL_ADDRESS", "start": 18, "end": 36, "score": 1.0}],
 "text_hash": "hmac-sha256:…", "occurrences": 3, "first_seen": "…", "last_seen": "…",
 "loki_selector": "{app=\"shop\", namespace=\"prod\"}"}
```

Use `loki_selector` together with the timestamps to open the original lines in Grafana. The
dashboard's findings table links there directly. Set `PII_HASH_KEY` so that short, guessable
lines can't be brute-forced from their hash. Without it, the hash is plain SHA-256.

### Sinks

Any combination of sinks can be enabled at the same time:

* `stdout_json`: finding records plus a `pii_run_summary` record, as JSON lines.
* `pushgateway`: replaces the job's group on every run. A failed run uses *pushadd* so that
  the previous `pii_run_last_success_timestamp_seconds` is kept.
* `otlp` (gRPC): `signals: [metrics, logs]`. Finding logs carry the masked excerpt as the body
  and the metadata as attributes, so in Loki they become structured metadata.

`--dry-run` turns all sinks off and prints a table instead.

### Metrics

Counters are **per-run totals**: every run is a fresh process or push. Query them with
`last_over_time(...)`, not `rate()`. If both Pushgateway and OTLP feed the same Prometheus,
collapse them with `max without (instance)`. The dashboard already does this. This only works if the OTLP
series carry no extra labels: if your backend promotes OTel resource attributes (e.g.
`service.instance.id`, which is new every run), use only one of the two metric sinks.

| metric | labels |
|---|---|
| `pii_findings_total` | `target`, `entity_type`, selected stream labels, [`field`] (every occurrence counted) |
| `pii_lines_scanned_total`, `pii_lines_with_findings_total` | `target`, selected stream labels |
| `pii_analyze_errors_total`, `pii_json_parse_failures_total`, `pii_max_lines_reached_total` | `target` |
| `pii_target_failed` | `target` |
| `pii_run_duration_seconds`, `pii_window_{start,end}_timestamp_seconds`, `pii_run_last_success_timestamp_seconds` | – |

Stream labels keep their name on metrics (`.` and other invalid characters become `_`; reserved
names such as `job` become `stream_job`). Set the top-level `metric_label_prefix` (e.g. `log_`)
to prefix them all. This matters for OTel labels such as `service_name`: on a metric they would
read as the service that *emitted* it, and they collide with resource attributes promoted to
labels or joined from `target_info`. With the prefix they become `log_service_name` etc.

Alert on `time() - pii_run_last_success_timestamp_seconds > 7200` (job not running or failing)
and on `pii_findings_total > 0`.

## Presidio image

[`docker/presidio-analyzer`](docker/presidio-analyzer) extends the official image with:

* `nlp-config.yaml`: spaCy `en_core_web_lg` and `de_core_news_lg`
* `recognizers.yaml`: generic pattern recognizers for every language, a German context for
  credit cards, custom `DE_TAX_ID`, `DE_ID_CARD`, and an example `INTERNAL_USER_ID`.
  `DateRecognizer` is disabled because every log line has a timestamp.

To add a language: add the model to `nlp-config.yaml` and the language to `analyzer.yaml` and
`recognizers.yaml`, then use it in a target's `languages`.

## Deployment

* `Dockerfile`: checker image (uv, multi-stage, non-root).
  `docker run … pii-loki-checker:… run -c /etc/pii-loki-checker/config.yaml`
* [`.github/workflows/docker.yaml`](.github/workflows/docker.yaml): runs `mise run ci`, then
  builds both images for `linux/amd64` and `linux/arm64` and pushes them to GHCR:
  `ghcr.io/mxab/presidio-loki-checker` and `ghcr.io/mxab/presidio-loki-checker-presidio-analyzer`.
  Tags: `main`/`latest`, `sha-<short>`, and `X.Y.Z`/`X.Y` for `vX.Y.Z` git tags. Pull requests
  build without pushing.
* [`deploy/examples/k8s`](deploy/examples/k8s): Presidio Deployment + Service, and the checker
  CronJob with `concurrencyPolicy: Forbid`. A `podFailurePolicy` stops exit code 1 (PII found)
  from being retried.
* [`deploy/examples/nomad`](deploy/examples/nomad): Presidio service job (Nomad service
  discovery) and the checker periodic batch job (`prohibit_overlap`). The checker finds Presidio
  through `nomadService` and reads its secrets from Nomad Variables.
* [`deploy/grafana/dashboard.json`](deploy/grafana/dashboard.json): import it and pick your
  Prometheus and Loki datasources.

Sizing: Presidio is the bottleneck (one HTTP call per unique text per language). Scale it
horizontally and raise `presidio.concurrency`. Within a run, the checker analyzes each unique
text only once. Shard big setups with one job per target (`--target`).

## Caveats

* **False positives.** NER-based entities (`PERSON`, `LOCATION`, `DATE_TIME`) are noisy on
  logs. Restrict `entities` per target, use `allow_list`, and raise `score_threshold`.
  Presidio gives every NER detection the same score, so the threshold does not separate a
  name from an identifier such as `public_44a6cff4`. `entity_match` does, by the shape of the
  detected text. For example, keep a `PERSON` only when it is two or more words of letters:

  ```yaml
  entity_match:
    PERSON: "[^\\W\\d_]+(?:[ '.-]+[^\\W\\d_]+)+"
  ```

  This also drops single-word names. Detections removed this way are not counted anywhere.
* **Feedback loop.** If the checker's own logs end up in Loki, keep them out of your target
  queries. They are masked, but scanning them is wasted work.
* Queries must be **log** queries. Metric queries (`count_over_time`, …) are rejected.

## Development

```sh
mise run fmt | lint | typecheck | test     # ruff, pyright (strict on src), pytest
mise run ci                                # lint + typecheck + test
mise run test:integration                  # against the compose stack (dev:up first)
```

Wiring uses [that-depends](https://that-depends.modern-python.org/)
(`src/pii_loki_checker/container.py`). Tests override providers, such as `settings`,
`run_options`, `analyzer`, or `clock`, instead of patching.

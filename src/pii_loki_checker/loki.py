"""Minimal async Loki ``query_range`` client with forward pagination."""

from __future__ import annotations

import logging
import ssl
from collections.abc import AsyncGenerator, Iterable
from typing import Any, cast

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential_jitter,
)

from pii_loki_checker.config import BasicAuth, BearerAuth, LokiConfig, LokiTlsConfig
from pii_loki_checker.models import LogEntry, TimeWindow

log = logging.getLogger(__name__)

QUERY_RANGE_PATH = "/loki/api/v1/query_range"
ENCODING_FLAGS_HEADER = "X-Loki-Response-Encoding-Flags"
CATEGORIZE_LABELS = "categorize-labels"


class LokiError(RuntimeError):
    pass


def build_ssl_context(tls: LokiTlsConfig, *, verify: bool = True) -> ssl.SSLContext:
    """Client-side TLS context: optional private CA and optional client certificate (mTLS)."""
    ctx = ssl.create_default_context(cafile=str(tls.ca_file) if tls.ca_file else None)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if tls.cert_file and tls.key_file:
        ctx.load_cert_chain(certfile=str(tls.cert_file), keyfile=str(tls.key_file))
    return ctx


def build_http_client(cfg: LokiConfig) -> httpx.AsyncClient:
    headers = {ENCODING_FLAGS_HEADER: CATEGORIZE_LABELS}
    if cfg.tenant_id:
        headers["X-Scope-OrgID"] = cfg.tenant_id
    auth: httpx.Auth | None = None
    match cfg.auth:
        case BasicAuth(username=user, password=pw):
            auth = httpx.BasicAuth(user, pw.get_secret_value())
        case BearerAuth(token=token):
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        case _:
            pass
    return httpx.AsyncClient(
        base_url=cfg.url,
        headers=headers,
        auth=auth,
        timeout=cfg.timeout.total_seconds(),
        verify=build_ssl_context(cfg.tls, verify=cfg.verify_tls),
    )


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, httpx.TransportError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in {429, 500, 502, 503, 504}
    return False


class LokiClient:
    def __init__(self, http: httpx.AsyncClient, cfg: LokiConfig) -> None:
        self._http = http
        self._cfg = cfg
        # httpcore uses sni_hostname for both SNI and certificate hostname verification.
        self._extensions: dict[str, str] = (
            {"sni_hostname": cfg.tls.server_name} if cfg.tls.server_name else {}
        )

    async def iter_entries(
        self,
        query: str,
        window: TimeWindow,
        *,
        structured_metadata_keys: Iterable[str] = (),
    ) -> AsyncGenerator[LogEntry]:
        """Yield every entry in ``window`` in timestamp order, one page in memory at a time.

        Pages forward by moving ``start`` to the last timestamp seen; entries at that boundary
        nanosecond that were already yielded are skipped on the next page.
        """
        sm_keys = frozenset(structured_metadata_keys)
        start_ns = window.start_ns
        end_ns = window.end_ns
        limit = self._cfg.page_size
        boundary_seen: set[tuple[int, str, str]] = set()

        while start_ns < end_ns:
            raw = await self._query_range(query, start_ns, end_ns, limit)
            entries = sorted(_parse_streams(raw, sm_keys), key=lambda e: e.ts_ns)
            if not entries:
                return

            new_entries = [e for e in entries if _identity(e) not in boundary_seen]
            for entry in new_entries:
                yield entry

            if len(entries) < limit:
                return

            last_ts = entries[-1].ts_ns
            if not new_entries:
                # A full page of entries sharing one timestamp that we've already seen:
                # more than `limit` lines at the same nanosecond. Skip ahead to avoid looping.
                log.warning(
                    "more than %d entries at timestamp %d; some may be skipped", limit, last_ts
                )
                start_ns = last_ts + 1
                boundary_seen.clear()
                continue

            if last_ts != start_ns:
                boundary_seen.clear()
            boundary_seen.update(_identity(e) for e in entries if e.ts_ns == last_ts)
            start_ns = last_ts

    async def _query_range(self, query: str, start_ns: int, end_ns: int, limit: int) -> Any:
        params: dict[str, str | int] = {
            "query": query,
            "start": start_ns,
            "end": end_ns,
            "limit": limit,
            "direction": "forward",
        }
        retrying = AsyncRetrying(
            stop=stop_after_attempt(self._cfg.max_retries + 1),
            wait=wait_exponential_jitter(multiplier=0.5, max=10),
            retry=retry_if_exception(_is_retryable),
            reraise=True,
        )
        try:
            async for attempt in retrying:
                with attempt:
                    resp = await self._http.get(
                        QUERY_RANGE_PATH, params=params, extensions=self._extensions
                    )
                    resp.raise_for_status()
                    return resp.json()
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:500]
            raise LokiError(f"Loki returned {exc.response.status_code}: {body}") from exc
        except httpx.HTTPError as exc:
            raise LokiError(f"Loki request failed: {exc!r}") from exc
        raise AssertionError("unreachable")  # pragma: no cover


def _identity(entry: LogEntry) -> tuple[int, str, str]:
    return (entry.ts_ns, repr(sorted(entry.stream.items())), entry.line)


def _parse_streams(raw: Any, sm_keys: frozenset[str]) -> list[LogEntry]:
    payload = cast("dict[str, Any]", raw) if isinstance(raw, dict) else {}
    if payload.get("status") != "success":
        raise LokiError(f"unexpected Loki response: {cast('object', raw)!s:.300}")
    data = cast("dict[str, Any]", payload["data"])
    if data.get("resultType") != "streams":
        raise LokiError(f"query must be a log query, got resultType={data.get('resultType')!r}")

    entries: list[LogEntry] = []
    for result in cast("list[dict[str, Any]]", data.get("result", [])):
        labels = cast("dict[str, str]", result.get("stream", {}))
        if sm_keys:
            stream = {k: v for k, v in labels.items() if k not in sm_keys}
            fallback_sm = {k: v for k, v in labels.items() if k in sm_keys}
        else:
            stream, fallback_sm = labels, {}
        for value in cast("list[list[Any]]", result.get("values", [])):
            sm = dict(fallback_sm)
            if len(value) > 2 and isinstance(value[2], dict):
                # categorize-labels encoding: {"structuredMetadata": {...}, "parsed": {...}}
                categorized = cast("dict[str, Any]", value[2])
                sm.update(cast("dict[str, str]", categorized.get("structuredMetadata") or {}))
            entries.append(
                LogEntry(
                    ts_ns=int(value[0]),
                    line=str(value[1]),
                    stream=stream,
                    structured_metadata=sm,
                )
            )
    return entries

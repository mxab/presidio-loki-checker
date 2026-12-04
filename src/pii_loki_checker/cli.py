"""Command line interface.

Exit codes: 0 = clean, 1 = PII found (unless --no-fail-on-findings), 2 = run failed.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from datetime import datetime
from enum import IntEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from pii_loki_checker.config import Settings, load_settings
from pii_loki_checker.container import Container
from pii_loki_checker.durations import parse_duration
from pii_loki_checker.models import RunSummary
from pii_loki_checker.runner import RunOptions
from pii_loki_checker.window import resolve_window

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)
log = logging.getLogger("pii_loki_checker")


class ExitCode(IntEnum):
    OK = 0
    FINDINGS = 1
    FAILED = 2


@app.callback()
def _root() -> None:
    """Scan Grafana Loki logs for PII using Microsoft Presidio."""


@app.command()
def run(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", envvar="PII_CONFIG", help="YAML config file"),
    ] = None,
    window: Annotated[
        str | None,
        typer.Option(help="last-hour | last-day | last:<duration>  (default from config)"),
    ] = None,
    from_: Annotated[
        datetime | None, typer.Option("--from", help="Explicit window start (ISO, UTC if naive)")
    ] = None,
    to: Annotated[
        datetime | None, typer.Option("--to", help="Explicit window end (default: now - lag)")
    ] = None,
    lag: Annotated[
        str | None, typer.Option(help="Ingestion lag before a window counts as full, e.g. 5m")
    ] = None,
    target: Annotated[
        list[str] | None, typer.Option("--target", "-t", help="Only scan these targets")
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Print a masked findings table; disable all sinks")
    ] = False,
    fail_on_findings: Annotated[
        bool | None,
        typer.Option(
            "--fail-on-findings/--no-fail-on-findings",
            help="Exit 1 when PII is found (default from config: true)",
        ),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Scan one time window and emit findings."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    try:
        settings = load_settings(config)
        now = datetime.now().astimezone()
        effective_lag = parse_duration(lag) if lag is not None else settings.lag
        time_window = resolve_window(
            window or settings.window, now=now, lag=effective_lag, start=from_, end=to
        )
        options = RunOptions(window=time_window, targets=tuple(target or ()), dry_run=dry_run)
    except (ValidationError, ValueError, FileNotFoundError) as exc:
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(ExitCode.FAILED) from exc

    try:
        summary = asyncio.run(execute(settings, options))
    except Exception as exc:
        log.exception("run failed")
        raise typer.Exit(ExitCode.FAILED) from exc

    fail = settings.fail_on_findings if fail_on_findings is None else fail_on_findings
    raise typer.Exit(exit_code(summary, fail_on_findings=fail))


async def execute(settings: Settings, options: RunOptions) -> RunSummary:
    Container.settings.override_sync(settings)
    Container.run_options.override_sync(options)
    try:
        runner = await Container.runner.resolve()
        return await runner.run()
    finally:
        await Container.tear_down()
        Container.reset_override_sync()


def exit_code(summary: RunSummary, *, fail_on_findings: bool) -> ExitCode:
    if summary.failed:
        return ExitCode.FAILED
    if summary.has_findings and fail_on_findings:
        return ExitCode.FINDINGS
    return ExitCode.OK


@app.command()
def validate(
    config: Annotated[Path, typer.Option("--config", "-c", envvar="PII_CONFIG")],
) -> None:
    """Validate a config file and print the resolved settings (secrets redacted)."""
    try:
        settings = load_settings(config)
    except (ValidationError, FileNotFoundError) as exc:
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(ExitCode.FAILED) from exc
    typer.echo(settings.model_dump_json(indent=2))


def main() -> None:
    app()

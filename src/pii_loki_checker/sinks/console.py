"""Human-readable findings table for ``--dry-run``."""

from __future__ import annotations

from collections.abc import Sequence

from rich.console import Console
from rich.table import Table
from rich.text import Text

from pii_loki_checker.models import Finding, RunSummary
from pii_loki_checker.sinks.base import NullSink


class ConsoleSink(NullSink):
    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None:
        c = self._console
        if findings:
            table = Table(title="PII findings (masked)", show_lines=True)
            table.add_column("target")
            table.add_column("stream")
            table.add_column("field")
            table.add_column("entities")
            table.add_column("n", justify="right")
            table.add_column("first seen")
            table.add_column("masked excerpt", overflow="fold")
            for f in findings:
                # Text() avoids interpreting log content as Rich markup.
                table.add_row(
                    Text(f.target),
                    Text(", ".join(f"{k}={v}" for k, v in sorted(f.stream.items()))),
                    Text(f.field),
                    Text(", ".join(f.entity_types)),
                    str(f.occurrences),
                    f.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
                    Text(f.masked_excerpt),
                )
            c.print(table)
        else:
            c.print("[green]No PII found.[/green]")

        stats = Table(
            title=f"Run {summary.window.start:%Y-%m-%d %H:%M} → {summary.window.end:%H:%M} UTC"
        )
        for col in ("target", "lines", "w/ findings", "detections", "errors", "status"):
            stats.add_column(col)
        for t in summary.targets:
            status = f"[red]failed: {t.error}[/red]" if t.failed else "ok"
            if t.max_lines_reached:
                status += " [yellow](max_lines reached)[/yellow]"
            stats.add_row(
                t.target,
                str(t.lines_scanned),
                str(t.lines_with_findings),
                str(t.detections),
                str(t.analyze_errors),
                status,
            )
        c.print(stats)
        c.print(f"duration: {summary.duration_seconds:.1f}s")

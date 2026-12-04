"""Write aggregated findings and the run summary as JSON lines to stdout."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from typing import TextIO

from pii_loki_checker.models import Finding, RunSummary
from pii_loki_checker.sinks.base import NullSink


class StdoutJsonSink(NullSink):
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream

    def finish(self, summary: RunSummary, findings: Sequence[Finding]) -> None:
        out = self._stream or sys.stdout
        for finding in findings:
            record = {"event": "pii_finding", **finding.model_dump(mode="json")}
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
        record = {"event": "pii_run_summary", **summary.model_dump(mode="json")}
        out.write(json.dumps(record, ensure_ascii=False) + "\n")
        out.flush()

"""Ordered static scan orchestration with a bounded native batch."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from .security_transport import Runtime
from .security_wire import (
    MAX_MATCHES,
    batch_finding_bound,
    batch_fits,
    batch_results,
    empty_batch_size,
    encoded_batch_row,
    make_batch,
    request_for_file,
)


@dataclass(frozen=True)
class FileObservation:
    path: Path
    text: str
    declared: bool = False


class OrderedScan:
    """Flush before unsupported input or an observed filesystem failure."""

    def __init__(self, route: Runtime | None, *, max_matches: int = MAX_MATCHES):
        self.route = route
        self.max_matches = max_matches
        self.pending: list[tuple[FileObservation, bytes]] = []
        self.size = empty_batch_size()
        self.findings = 0

    def flush(self):
        if not self.pending:
            return []
        pending = self.pending
        # Clear once before dispatch. Uncertain response never triggers replay.
        self.pending = []
        self.size = empty_batch_size()
        self.findings = 0
        rows = [(wire, item.text) for item, wire in pending]
        batch = make_batch(rows)
        route = self.route
        if batch is None or route is None:
            raise RuntimeError("Invalid native security batch staging")
        deadline = time.monotonic() + 30.0
        results = batch_results(lambda wire: route.call(wire, deadline=deadline), batch, rows)
        return [(item, result) for (item, _), result in zip(pending, results, strict=True)]

    def push(self, item: FileObservation):
        """Returns completed rows; None receipt is positive compatibility only."""
        if self.route is None:
            return [(item, None)]
        wire = request_for_file(item.path, item.text, declared=item.declared, max_matches=self.max_matches)
        if wire is None:
            return [*self.flush(), (item, None)]
        row_size = len(encoded_batch_row(wire))
        findings = batch_finding_bound(item.text)
        size = self.size + row_size + bool(self.pending)
        if batch_fits(len(self.pending) + 1, size, self.findings + findings):
            self.pending.append((item, wire))
            self.size = size
            self.findings += findings
            return []
        completed = self.flush()
        size = empty_batch_size() + row_size
        if not batch_fits(1, size, findings):
            # Exact capacity proof before dispatch, not a failed native call.
            return [*completed, (item, None)]
        self.pending.append((item, wire))
        self.size = size
        self.findings = findings
        return completed

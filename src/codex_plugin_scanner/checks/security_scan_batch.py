"""Ordered static scan orchestration with a bounded native batch."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from .security_transport import Runtime
from .security_wire import (
    MAX_MATCHES,
    SecurityProjectionError,
    batch_finding_bound,
    batch_fits,
    batch_results,
    empty_batch_size,
    encoded_batch_row,
    file_result,
    make_batch,
    request_for_file,
)


@dataclass(frozen=True)
class FileObservation:
    path: Path
    text: str
    declared: bool = False


class OrderedScan:
    """Flush in original order; capacity-only staging never replays a dispatched request."""

    def __init__(self, route: Runtime, *, max_matches: int = MAX_MATCHES):
        self.route = route
        self.max_matches = max_matches
        self.pending: list[tuple[FileObservation, bytes]] = []
        self.size = empty_batch_size()
        self.findings = 0
        self.single = False

    def flush(self):
        if not self.pending:
            return []
        pending = self.pending
        single = self.single
        # Clear once before dispatch. Uncertain response never triggers replay.
        self.pending = []
        self.size = empty_batch_size()
        self.findings = 0
        self.single = False
        rows = [(wire, item.text) for item, wire in pending]
        route = self.route
        deadline = time.monotonic() + (60.0 if single else 30.0)
        if single:
            if len(rows) != 1:
                raise RuntimeError("Invalid native single-file staging")
            wire, source = rows[0]
            results = [file_result(lambda raw: route.call(raw, deadline=deadline), wire, source)]
        else:
            batch = make_batch(rows)
            if batch is None:
                raise RuntimeError("Invalid native security batch staging")
            results = batch_results(lambda wire: route.call(wire, deadline=deadline), batch, rows)
        return [(item, result) for (item, _), result in zip(pending, results, strict=True)]

    def push(self, item: FileObservation):
        """Return prior completed rows and stage this file for its only native dispatch."""
        wire = request_for_file(item.path, item.text, declared=item.declared, max_matches=self.max_matches)
        if wire is None:
            raise SecurityProjectionError("Native static source observations unavailable")
        findings = batch_finding_bound(item.text)
        row_size = len(encoded_batch_row(wire)) if batch_fits(1, len(wire), findings) else len(wire)
        size = self.size + row_size + bool(self.pending)
        if not self.single and batch_fits(len(self.pending) + 1, size, self.findings + findings):
            self.pending.append((item, wire))
            self.size = size
            self.findings += findings
            return []
        completed = self.flush()
        size = empty_batch_size() + row_size
        self.single = not batch_fits(1, size, findings)
        self.pending.append((item, wire))
        self.size = size
        self.findings = findings
        return completed

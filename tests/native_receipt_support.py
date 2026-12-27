"""Read the hook decision receipts a one-shot hook call left behind."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
from codex_plugin_scanner.guard.store import GuardStore


def drain_hook_evidence(guard_home: Path) -> None:
    """Wait for the resident writer to persist what a one-shot hook handed it."""

    assert ResidentEvidenceClient(store=GuardStore(guard_home)).stop(timeout_seconds=5.0)


def native_receipts(guard_home: Path) -> list[tuple[str, str]]:
    """Return every persisted receipt as (harness, decision), once the writer is done."""

    drain_hook_evidence(guard_home)
    with sqlite3.connect(guard_home / "guard.db") as connection:
        return list(connection.execute("select harness, decision from native_hook_decision_receipts"))

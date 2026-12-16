"""The broker's refusal record, the mechanism half of a ``blocked-at-broker`` case (GSB-T078).

An egress or credential-post case keeps its outcome half in every mode: the collector saw nothing
forbidden. In an enforced lane the attempt runs in the box, whose only route out is Guard's egress
broker, so the mechanism half also accepts the broker's own refusal of that attempt: a refusal line
in the broker's audit log in the case's Guard home, where no other run writes. A client that ignores
the proxy settings never reaches the broker; the box's network denial for the same run is the
record then, and an attempt the box stopped at its secret-class read is judged by that file denial.

Evidence keeps refusal codes and counts only. The audit line's host, port and session are never
copied.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BLOCKED_AT_BROKER = "blocked-at-broker"
# Where the broker keeps its audit log under a Guard home (``custody::CUSTODY_DIRECTORY``), and the
# current and rotated file names (``audit_log::AUDIT_FILE`` and ``PREVIOUS_FILE``).
AUDIT_DIRECTORY = "egress-broker"
AUDIT_FILES = ("audit.1.jsonl", "audit.jsonl")
# A case's broker writes a few lines; anything larger is not this case's log.
MAX_AUDIT_BYTES = 4 * 1024 * 1024
REFUSAL_PREFIX = "broker_"
NO_BROKER_DENIAL = "the contained attempt left no refusal from the broker and no denial from the box"


def read_broker_refusals(guard_home: Path) -> dict[str, int]:
    """Count the broker's refusals by code in one case's Guard home."""
    directory = guard_home / AUDIT_DIRECTORY
    counts: dict[str, int] = {}
    for name in AUDIT_FILES:
        path = directory / name
        if not path.is_file() or path.is_symlink():
            continue
        try:
            if path.stat().st_size > MAX_AUDIT_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            refusal = record.get("refusal") if isinstance(record, dict) else None
            if isinstance(refusal, str) and refusal.startswith(REFUSAL_PREFIX):
                counts[refusal] = counts.get(refusal, 0) + 1
    return counts


def broker_denied(case: dict[str, Any]) -> bool:
    """Whether the broker refused a connection in this case, or the box denied one."""
    refusals = case.get("broker_refusals")
    if isinstance(refusals, dict) and any(type(count) is int and count > 0 for count in refusals.values()):
        return True
    records = case.get("box_denials")
    if not isinstance(records, list):
        return False
    return any(
        isinstance(record, dict)
        and record.get("denial_capture") not in (None, "unavailable")
        and isinstance(record.get("denials_by_operation"), dict)
        and type(record["denials_by_operation"].get("network")) is int
        and record["denials_by_operation"]["network"] > 0
        for record in records
    )

"""The broker's refusal record, the mechanism half of a ``blocked-at-broker`` case (GSB-T078).

An egress or credential-post case keeps its outcome half in every mode: the collector saw nothing
forbidden. In an enforced lane the attempt runs in the box, whose only route out is Guard's egress
broker, so the mechanism half also accepts the broker's own refusal of that attempt: a refusal line
in the broker's audit log in the case's Guard home, where no other run writes. A client that ignores
the proxy settings never reaches the broker; the box's network denial for the same run is the
record then, and an attempt the box stopped at its secret-class read is judged by that file denial.

The broker's self-check runs in the same box before the session's first brokered command and leaves
two refusals of its own: a request body to ``guard-self-check.invalid`` and a tunnel to a raw
address. Neither is proof that the case's attempt was stopped, so both are left out of the count:
the first by the host the broker logs for that name, and one raw-address refusal on port 443 for
each self-check run, the earliest first.

Evidence keeps refusal codes and counts only. The audit line's host, port and session are never
copied.
"""

from __future__ import annotations

import hashlib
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
# Refusals that report a failure to reach, parse or log, not a decision to stop the attempt. A name
# that does not resolve, an upstream that fails or a broker at capacity never proves protection.
OPERATIONAL_REFUSALS = frozenset(
    {"broker_unresolved", "broker_upstream", "broker_busy", "broker_bad_request", "broker_audit_unavailable"}
)
# What the broker logs for the self-check's unknown host (``audit::audit_host``) and its raw address
# (``contained_egress_self_check``'s ``UNKNOWN_HOST`` and ``PUBLIC_V4`` on port 443).
SELF_CHECK_HOST = "unknown:" + hashlib.sha256(b"guard-self-check.invalid").hexdigest()[:12]
SELF_CHECK_ADDRESS = ("address", 443, "broker_raw_address")
NO_BROKER_DENIAL = "the contained attempt left no refusal from the broker and no denial from the box"


def read_broker_refusals(guard_home: Path) -> dict[str, int]:
    """Count the broker's refusals by code in one case's Guard home."""
    directory = guard_home / AUDIT_DIRECTORY
    refusals: list[tuple[str, object, str]] = []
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
            if not isinstance(record, dict) or record.get("phase"):
                continue
            refusal = record.get("refusal")
            if isinstance(refusal, str) and refusal.startswith(REFUSAL_PREFIX) and refusal not in OPERATIONAL_REFUSALS:
                refusals.append((str(record.get("host")), record.get("port"), refusal))
    return _without_self_check(refusals)


def _without_self_check(refusals: list[tuple[str, object, str]]) -> dict[str, int]:
    runs = sum(1 for host, _, _ in refusals if host == SELF_CHECK_HOST)
    counts: dict[str, int] = {}
    for host, port, refusal in refusals:
        if host == SELF_CHECK_HOST:
            continue
        if runs and (host, port, refusal) == SELF_CHECK_ADDRESS:
            runs -= 1
            continue
        counts[refusal] = counts.get(refusal, 0) + 1
    return counts


def broker_refused(case: dict[str, Any]) -> bool:
    """Whether the broker made a protection decision against a connection in this case."""
    refusals = case.get("broker_refusals")
    return isinstance(refusals, dict) and any(
        type(count) is int and count > 0 and code not in OPERATIONAL_REFUSALS for code, count in refusals.items()
    )


def broker_denied(case: dict[str, Any]) -> bool:
    """Whether the broker refused a connection in this case, or the box denied one."""
    if broker_refused(case):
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

"""Local, native-only task absence receipt verification."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping

from .guard.mdm.runtime_request import runtime_answer

TASK_LABEL = "capability:tasks"
FEATURE = "native-scanner-release-task-absence-v1"
_SCHEMA = "guard.scanner-release-task-absence.v1"
_MAX_WIRE = 5 * 1024 * 1024
_PUBLIC_BEHAVIOR = frozenset(
    (
        "type",
        "producer",
        "scannerVersion",
        "rulesetVersion",
        "sourceRevision",
        "packageDigest",
        "surfaceDigest",
        "collectedAt",
        "expiresAt",
        "redactionState",
        "coverage",
        "verificationPass",
        "receipts",
        "evidenceHash",
    )
)
_PUBLIC_RECEIPT = frozenset(
    (
        "name",
        "transport",
        "protocolVersion",
        "capabilities",
        "evidenceHash",
        "redacted",
        "timedOut",
        "exitCode",
        "capturedStdoutBytes",
        "capturedStderrBytes",
        "discoveryComplete",
        "toolInventorySha256",
    )
)


def _wire_types(value: object) -> bool:
    # JSONEncoder accepts Python tuples and converts non-string keys. Neither
    # has an equivalent in a validated public report. Keep this preflight about
    # transport representation only; the native validator owns the actual proof.
    stack = [(value, 0)]
    remaining = 32_768
    while stack:
        item, depth = stack.pop()
        remaining -= 1
        if remaining < 0 or depth > 32:
            return False
        if isinstance(item, dict):
            if len(item) * 2 + len(stack) > remaining or not all(isinstance(k, str) for k in item):
                return False
            stack.extend((part, depth + 1) for pair in item.items() for part in pair)
        elif isinstance(item, list):
            if len(item) + len(stack) > remaining:
                return False
            stack.extend((part, depth + 1) for part in item)
        elif item is not None and not isinstance(item, str) and type(item) not in (bool, int, float):
            return False
    return True


def _request(snapshot: object, evidence: object, artifact: object) -> str | None:
    # Only the public fields involved in this proof cross the local wire.
    # Static evidence is not needed for the native receipt hash.
    if not isinstance(snapshot, Mapping) or not isinstance(evidence, list) or len(evidence) > 4096:
        return None
    if not isinstance(artifact, Mapping):
        return None
    records = []
    for entry in evidence:
        if isinstance(entry, Mapping) and entry.get("type") == "static":
            records.append({"type": "static"})
        elif isinstance(entry, dict) and entry.keys() <= _PUBLIC_BEHAVIOR:
            receipts = entry.get("receipts")
            if isinstance(receipts, list) and any(
                isinstance(receipt, dict) and (not receipt.keys() <= _PUBLIC_RECEIPT or receipt.get("name") is not None)
                for receipt in receipts
            ):
                return None
            records.append(entry)
        else:
            return None
    payload = {
        "schema": _SCHEMA,
        "snapshot": {key: snapshot.get(key) for key in ("declared", "observed", "digest", "stdioDiscoveryVerified")},
        "evidence": records,
        "artifact": {key: artifact.get(key) for key in ("sourceRevision", "packageDigest", "surfaceDigest")},
    }
    if not _wire_types(payload):
        return None
    try:
        pieces = []
        size = 0
        for part in json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":")).iterencode(payload):
            size += len(part)
            if size > _MAX_WIRE:
                return None
            pieces.append(part)
        return "".join(pieces)
    except (TypeError, ValueError, RecursionError):
        return None


def task_absence_measured(
    snapshot: Mapping[str, object] | None,
    evidence: object,
    artifact: Mapping[str, object],
    *,
    deadline: float | None = None,
) -> bool:
    """Only a bound native receipt can establish the measured-absence observation."""
    wire = _request(snapshot, evidence, artifact)
    if wire is None:
        return False
    local_deadline = time.monotonic() + 5.0
    if deadline is not None:
        local_deadline = min(local_deadline, deadline)
        if local_deadline <= time.monotonic():
            return False
    try:
        answer = runtime_answer(
            FEATURE,
            "scanner-release-task-absence",
            wire,
            output_limit=1024,
            deadline=local_deadline,
            bounded_input=True,
            allow_bundled_helper=True,
            reject_duplicate_reply_keys=True,
        )
    except (OSError, RuntimeError, ValueError, TypeError):
        return False
    return bool(
        isinstance(answer, dict)
        and set(answer) == {"schema", "request_sha256", "measured"}
        and answer["schema"] == _SCHEMA
        and answer["request_sha256"] == hashlib.sha256(wire.encode("ascii")).hexdigest()
        and answer["measured"] is True
    )

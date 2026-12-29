"""Private headless receipt facts: only fields consumed by the old receipt."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from .action_lattice import normalize_guard_action

# Existing store transport has a 4 MiB canonical request cap. Leave room for
# its envelope, context, and escaping before selecting the new receipt method.
_MAX_FACTS_BYTES = 1024 * 1024


def _canonical_catalog_bytes(data: bytes) -> bytes:
    """Normalize Git checkout line endings only; schema bytes/order stay exact."""
    return data.replace(b"\r\n", b"\n")


# These are closed, public top-level field names from the actual app, package
# shim/repair, audit and bundle-summary producers. Only their indices travel.
_RESULT_KEY_BYTES = _canonical_catalog_bytes(
    (Path(__file__).resolve().parent / "contracts" / "headless-receipt-result-keys.v1.json").read_bytes()
)
_RESULT_KEY_NAMES = tuple(json.loads(_RESULT_KEY_BYTES))
_RESULT_KEY_CATALOG = hashlib.sha256(_RESULT_KEY_BYTES).hexdigest()
_RESULT_KEY_IDS = {name: index for index, name in enumerate(_RESULT_KEY_NAMES)}


def _text(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def project_headless_facts(
    *,
    harness: str,
    operation: str,
    payload: Mapping[str, object],
    result: Mapping[str, object],
    workspace_id: str | None,
    location_id: str | None,
    cloud_sync: Mapping[str, object] | None,
    policy_decision: str | None,
    capabilities_summary: str | None,
    artifact_name: str | None,
    scanner_evidence_extra: Mapping[str, object] | None,
    receipt_id: str,
    timestamp: str,
) -> dict[str, object] | None:
    """Return None before any dispatch for explicitly unsupported input shapes."""
    if not all(isinstance(value, str) for value in (harness, operation, receipt_id, timestamp)):
        return None
    if any(
        value is not None and not isinstance(value, str)
        for value in (workspace_id, location_id, policy_decision, capabilities_summary, artifact_name)
    ):
        return None
    keys = list(result)
    if not all(isinstance(key, str) and key in _RESULT_KEY_IDS for key in keys):
        return None
    cursor: dict[str, object] | None = None
    extra = dict(scanner_evidence_extra) if scanner_evidence_extra is not None else None
    if harness == "cursor":
        # The actual app caller supplies exactly pending; arbitrary direct
        # public callers still use the original contract rather than exporting
        # a cloud response or additional private fields to the resident.
        if cloud_sync is not None and dict(cloud_sync) != {"status": "pending"}:
            return None
        raw_action = result.get("cursor_action")
        action = raw_action if isinstance(raw_action, dict) else {}
        surface = (
            _text(action.get("surface"))
            or _text(payload.get("surface"))
            or _text(payload.get("editor_or_cli"))
            or "editor"
        )
        action_name = _text(action.get("action")) or operation
        if not action_name or action_name != action_name.strip():
            return None
        evidence = action.get("evidence")
        evidence_fields = evidence if isinstance(evidence, dict) else {}
        cursor = {
            "surface": surface,
            "action": action_name,
            "scope": _text(evidence_fields.get("actionScope")) or f"cursor:{surface}:{action_name}",
            "status": _text(action.get("status")) or "unknown",
            "error_reason": _text(payload.get("error_reason")),
        }
        # These values never survived the original Cursor receipt overrides.
        # Do not newly disclose them by sending a losing candidate.
        artifact_name = capabilities_summary = None
        if extra is not None:
            for name in ("action_scope", "cloud_sync_status", "cursor_status", "editor_or_cli", "error_reason"):
                extra.pop(name, None)
    facts: dict[str, object] = {
        "harness": harness,
        "operation": operation,
        "location_id": location_id,
        "workspace_id": workspace_id,
        "result_key_ids": sorted(_RESULT_KEY_IDS[key] for key in keys),
        "result_key_catalog": _RESULT_KEY_CATALOG,
        "policy_decision": normalize_guard_action(policy_decision or "allow", unknown_action="require-reapproval"),
        "capabilities_summary": capabilities_summary,
        "artifact_name": artifact_name,
        "scanner_evidence_extra": extra,
        "cursor": cursor,
        "receipt_id": receipt_id,
        "timestamp": timestamp,
    }
    # Reject unsupported Python-only string/number shapes before transport.
    # The known JSON facts are encoded once incrementally, never a raw result.
    size = 0
    try:
        for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(facts):
            chunk.encode("utf-8")
        for chunk in json.JSONEncoder(ensure_ascii=True, allow_nan=False).iterencode(facts):
            size += len(chunk)
            if size > _MAX_FACTS_BYTES:
                return None
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None
    return facts


def validate_headless_summary(facts: Mapping[str, object], response: object) -> dict[str, object]:
    """Require the exact already-bound receipt summary; never retry a refused write."""
    expected = {
        "id": facts["receipt_id"],
        "operation": facts["operation"],
        "status": "completed",
        "timestamp": facts["timestamp"],
    }
    cursor = facts["cursor"]
    if isinstance(cursor, dict):
        expected.update(
            {
                "action_scope": cursor["scope"],
                "cloud_sync": {"status": "pending"},
                "editor_or_cli": cursor["surface"],
            }
        )
    if not isinstance(response, dict) or response != expected:
        raise RuntimeError("native headless receipt summary unavailable")
    # Preserve the old display field order irrespective of the resident map.
    return {key: response[key] for key in expected}

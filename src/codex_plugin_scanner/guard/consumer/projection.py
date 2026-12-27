"""Store reads and resident queries for the consumer artifact projection.

Python reads the store and the harness and sends typed evidence. The resident
owns what that evidence means (capability delta, diff, history, provenance,
incident copy, result rows and decision outcomes), so nothing here interprets
it.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..models import GuardArtifact
from ..native_consumer_artifact_project import native_consumer_project
from ..store import GuardStore

_METADATA_KEYS = (
    "request_summary",
    "runtime_request_summary",
    "prompt_summary",
    "env_keys",
    "codex_hook_identity",
    "watch_only_observation",
    "watch_only_authoritative_action",
)
_SUMMARY_KEYS = ("request_summary", "runtime_request_summary", "prompt_summary")
_EVENT_SCAN_LIMIT = 1000
_ADVISORY_SCAN_LIMIT = 200


def wire_artifact(artifact: GuardArtifact) -> dict[str, object]:
    """The artifact fields the capability and incident logic read."""

    metadata: dict[str, object] = {key: artifact.metadata[key] for key in _METADATA_KEYS if key in artifact.metadata}
    rendered: dict[str, str] = {}
    for key in _SUMMARY_KEYS:
        if key in metadata and not isinstance(metadata[key], str):
            # Launch and incident copy only ever used string summaries; the capability text
            # still saw Python's rendering, so that travels under its own key.
            rendered[key] = str(metadata.pop(key) or "")
    if rendered:
        metadata["capability_text_summaries"] = rendered
    if "mcp_tool_identity" in artifact.metadata:
        metadata["mcp_tool_identity"] = True
    return {
        "artifact_id": artifact.artifact_id,
        "name": artifact.name,
        "harness": artifact.harness,
        "artifact_type": artifact.artifact_type,
        "source_scope": artifact.source_scope,
        "config_path": artifact.config_path,
        "command": artifact.command,
        "args": list(artifact.args),
        "url": artifact.url,
        "transport": artifact.transport,
        "publisher": artifact.publisher,
        "metadata": metadata,
    }


def _event_artifact_id(event: Mapping[str, object]) -> object:
    payload = event.get("payload")
    return payload.get("artifact_id") if isinstance(payload, dict) else None


def _legacy_history(store: GuardStore, harness: str, artifact_id: str, publisher: str | None) -> dict[str, object]:
    item = store.find_inventory_item(artifact_id)
    names = [
        event["event_name"]
        for event in store.list_events(limit=_EVENT_SCAN_LIMIT)
        if _event_artifact_id(event) == artifact_id and isinstance(event.get("event_name"), str)
    ]
    advisories = [
        {
            "severity": str(advisory.get("severity", "")),
            "signature_verified": bool(advisory.get("signatureVerified")),
            "attestation_verified": bool(advisory.get("attestationVerified")),
            "advisory_id": advisory["advisoryId"]
            if isinstance(advisory.get("advisoryId"), str) and advisory["advisoryId"]
            else None,
        }
        for advisory in (store.list_cached_advisories(limit=_ADVISORY_SCAN_LIMIT) if publisher is not None else ())
        if advisory.get("publisher") == publisher
    ]
    return {
        "inventory_item": (
            {key: item[key] if isinstance(item.get(key), str) else None for key in ("first_seen_at", "last_seen_at")}
            if isinstance(item, dict)
            else None
        ),
        "decision_counts": dict(store.receipt_decision_counts(harness, artifact_id)),
        "event_names": names,
        "advisories": advisories,
    }


def _native_history_result(answer: object) -> dict[str, object] | None:
    """Validate the exact history reply; None is the bound legacy-decode outcome."""
    if answer == {"outcome": "legacy_decode_required"}:
        return None
    if (
        not isinstance(answer, dict)
        or set(answer) != {"outcome", "history"}
        or answer.get("outcome") != "history"
        or not isinstance(history := answer.get("history"), dict)
        or set(history) != {"inventory_item", "decision_counts", "event_names", "advisories"}
    ):
        raise ValueError("native_consumer_history_invalid")
    item = history["inventory_item"]
    counts = history["decision_counts"]
    names = history["event_names"]
    advisories = history["advisories"]
    if (
        (
            item is not None
            and (
                not isinstance(item, dict)
                or set(item) != {"first_seen_at", "last_seen_at"}
                or not all(value is None or isinstance(value, str) for value in item.values())
            )
        )
        or not isinstance(counts, dict)
        or not all(isinstance(key, str) and type(value) is int and value >= 0 for key, value in counts.items())
        or not isinstance(names, list)
        or len(names) > _EVENT_SCAN_LIMIT
        or not all(isinstance(value, str) for value in names)
        or not isinstance(advisories, list)
        or len(advisories) > _ADVISORY_SCAN_LIMIT
        or not all(
            isinstance(row, dict)
            and set(row) == {"severity", "signature_verified", "attestation_verified", "advisory_id"}
            and isinstance(row["severity"], str)
            and isinstance(row["signature_verified"], bool)
            and isinstance(row["attestation_verified"], bool)
            and (row["advisory_id"] is None or isinstance(row["advisory_id"], str))
            for row in advisories
        )
    ):
        raise ValueError("native_consumer_history_invalid")
    return history


def _history(store: GuardStore, harness: str, artifact_id: str, publisher: str | None) -> dict[str, object]:
    """One consistent resident snapshot, or the verified older compatibility path."""
    from ..native_guard_store import CONSUMER_HISTORY_FEATURE, GUARD_STORE_FEATURE
    from ..native_runtime import native_runtime_status
    from ..store_connection_scope import owns_scope

    # Partial store test adapters implement the original read protocol, not
    # the native store boundary. This is not an unavailable-resident fallback.
    # Do not introduce a new snapshot inside a caller's shared connection
    # scope. Preserve the old method-by-method behavior there.
    if not isinstance(store, GuardStore) or owns_scope(store):
        return _legacy_history(store, harness, artifact_id, publisher)
    status = native_runtime_status()
    capabilities = status.capabilities
    if (
        status.available
        and status.compatible
        and status.identity is not None
        and capabilities is not None
        and GUARD_STORE_FEATURE in capabilities.features
        and CONSUMER_HISTORY_FEATURE not in capabilities.features
    ):
        return _legacy_history(store, harness, artifact_id, publisher)

    # Python's JSON recursion limit includes the caller stack. Leave a
    # conservative reserve for JSON decoder, store, and transport frames.
    depth = 0
    frame = sys._getframe()
    while frame is not None:
        depth += 1
        frame = frame.f_back
    remaining_depth = sys.getrecursionlimit() - depth - 64
    if remaining_depth <= 0:
        return _legacy_history(store, harness, artifact_id, publisher)
    max_int_digits = sys.get_int_max_str_digits() if hasattr(sys, "get_int_max_str_digits") else 0
    answer = store._native_store_call(
        "consumer_artifact_history",
        {
            "harness": harness,
            "artifact_id": artifact_id,
            "publisher": publisher,
            "max_int_digits": max_int_digits,
            "validate_depth": min(128, remaining_depth),
        },
    )
    history = _native_history_result(answer)
    if history is None:
        # Exact acknowledged no-write result: the active Python decoder alone
        # can preserve unusual stored JSON and its precise error behavior.
        return _legacy_history(store, harness, artifact_id, publisher)
    return history


def _home(store: GuardStore) -> Path | None:
    return getattr(store, "guard_home", None)


_NO_HISTORY: dict[str, object] = {
    "inventory_item": None,
    "decision_counts": {},
    "event_names": [],
    "advisories": [],
}


def artifact_evidence(
    store: GuardStore | None,
    artifact: GuardArtifact,
    *,
    payload: Mapping[str, object],
    content_hash: str,
    previous: Mapping[str, object] | None,
    with_history: bool = True,
    guard_home: Path | None = None,
) -> dict[str, Any]:
    """Diff, capability snapshot and delta, history and provenance of one artifact.

    ``store=None`` (a bare diff) and ``with_history=False`` (inventory-only
    skills, which never read history) send the empty history.
    """

    capabilities = store.get_artifact_capability(artifact.harness, artifact.artifact_id) if store is not None else None
    history = (
        _history(store, artifact.harness, artifact.artifact_id, artifact.publisher)
        if store is not None and with_history
        else dict(_NO_HISTORY)
    )
    return native_consumer_project(
        "artifact_evidence",
        {
            "artifact": wire_artifact(artifact),
            "current_payload": dict(payload),
            "payload_keys": list(payload),
            "current_hash": content_hash,
            "previous_snapshot": dict(previous) if previous is not None else None,
            "previous_capabilities": capabilities.to_dict() if capabilities is not None else None,
            "history": history,
        },
        guard_home=_home(store) if store is not None else guard_home,
    )


def artifact_outcome(
    store: GuardStore,
    harness: str,
    artifact: GuardArtifact,
    evidence: Mapping[str, object],
    **decision: object,
) -> dict[str, Any]:
    """What the composed decision means for a detected artifact."""

    return native_consumer_project(
        "artifact_outcome",
        {"harness": harness, "artifact": wire_artifact(artifact), "evidence": dict(evidence), **decision},
        guard_home=_home(store),
    )


def removed_outcome(store: GuardStore, harness: str, **fields: object) -> dict[str, Any]:
    """What the composed decision means for an artifact removed from the harness."""

    return native_consumer_project("removed_outcome", {"harness": harness, **fields}, guard_home=_home(store))

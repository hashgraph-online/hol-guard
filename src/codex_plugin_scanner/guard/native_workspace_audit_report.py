"""Bounded Rust merge of local workspace audit report metadata."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from .native_context import _resolve_digest_home
from .native_package_approval_hash import _transport
from .native_workspace_inventory import NativeWorkspaceInventoryError, audit_transport_deadline, check_audit_deadline

_FEATURE = "workspace-audit-batch-metadata-v1"
_MAX_METADATA_BYTES = 512 * 1024


def native_merge_workspace_evaluations(evaluations: list[dict[str, object]], store: Any) -> dict[str, object] | None:
    """Assemble the Rust plan using the original opaque package rows.

    None is a pre-dispatch compatibility result for a report whose metadata
    cannot fit the bounded operation. A capable runtime's refusal is an error.
    """
    envelopes: list[dict[str, object]] = []
    encoded: list[str] = []
    used = 0
    for origin in evaluations:
        check_audit_deadline()
        envelope = {key: value for key, value in origin.items() if key != "packages"}
        try:
            # The bound outer request hashes these as strings. This retains
            # Python's finite float spelling without changing the shared digest.
            document = json.dumps(envelope, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
            used += len(document)
        except (TypeError, ValueError):
            return None
        if used > _MAX_METADATA_BYTES:
            return None
        envelopes.append(envelope)
        encoded.append(document)

    with audit_transport_deadline() as deadline:
        response = _transport(
            {"query": {"query": "batch_metadata", "evaluations_json": encoded}},
            _resolve_digest_home(Path(store.guard_home)),
            operation="package_audit_projection",
            feature=_FEATURE,
            error=NativeWorkspaceInventoryError,
            deadline_monotonic=deadline,
        )
    winner = response.get("winner")
    metadata = response.get("metadata")
    if (
        set(response) != {"winner", "metadata"}
        or type(winner) is not int
        or not 0 <= winner < len(evaluations)
        or not isinstance(metadata, dict)
    ):
        raise NativeWorkspaceInventoryError("Native workspace audit report invalid")
    metadata = cast("dict[str, object]", metadata)
    original = evaluations[winner]
    if set(metadata) != set(envelopes[winner]):
        raise NativeWorkspaceInventoryError("Native workspace audit report invalid")

    result: dict[str, object] = {}
    for key, value in original.items():
        if key == "packages":
            result[key] = (
                [package for row in evaluations for package in _packages(row.get("packages"))]
                if isinstance(value, list)
                else value
            )
            continue
        projected = metadata[key]
        if (
            (isinstance(value, list) and not isinstance(projected, list))
            or (isinstance(value, bool) and not isinstance(projected, bool))
            or (not isinstance(value, (list, bool)) and projected != value)
        ):
            raise NativeWorkspaceInventoryError("Native workspace audit report invalid")
        result[key] = projected
    return result


def _packages(value: object) -> list[object]:
    return cast("list[object]", value) if isinstance(value, list) else []

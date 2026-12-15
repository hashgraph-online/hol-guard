"""Bounded wire fields for Rust continuation identity and snapshot validation."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import cast

from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority


def correlation_fields(value: Mapping[str, object]) -> dict[str, object]:
    """Only send potential correlation IDs, never the surrounding action or metadata."""
    return {
        key: candidate
        for key in ("correlationId", "correlation_id")
        if isinstance(raw := value.get(key), str) and len(candidate := raw.strip()) == 40 and candidate.isascii()
    }


def correlation_request(row: Mapping[str, object]) -> dict[str, object]:
    request = correlation_fields(row)
    for field in ("continuation_snapshot", "continuation_snapshot_json", "decision_v2_json", "action_envelope_json"):
        nested = row.get(field)
        if isinstance(nested, Mapping):
            request[field] = correlation_fields(cast(Mapping[str, object], nested))
    return request


def canonical_continuation_correlation_id(
    *,
    request_id: str,
    request_row: Mapping[str, object],
    operation_metadata: Mapping[str, object],
    guard_home: Path | None = None,
) -> str:
    answer = native_runner_authority(
        "continuation_correlation",
        {
            "request_id": request_id,
            "request": correlation_request(request_row),
            "operation_metadata": correlation_fields(operation_metadata),
        },
        guard_home=guard_home,
    )
    correlation = answer.get("correlation_id")
    if not isinstance(correlation, str) or not correlation:
        raise NativeRunnerAuthorityError("continuation_correlation_invalid")
    return correlation


def validated_continuation_snapshot(value: object, *, guard_home: Path | None = None) -> dict[str, object] | None:
    if not isinstance(value, Mapping):
        return None
    row = cast(Mapping[object, object], value)
    if len(row) != 5 or any(
        not isinstance(key, str) or not isinstance(item, (str, bool, type(None))) for key, item in row.items()
    ):
        return None
    answer = native_runner_authority("continuation_validate_snapshot", {"snapshot": dict(row)}, guard_home=guard_home)
    if "snapshot" not in answer:
        raise NativeRunnerAuthorityError("continuation_snapshot_missing")
    snapshot = answer["snapshot"]
    if snapshot is None:
        return None
    if not isinstance(snapshot, dict):
        raise NativeRunnerAuthorityError("continuation_snapshot_invalid")
    return cast(dict[str, object], snapshot)

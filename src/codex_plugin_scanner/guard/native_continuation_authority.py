"""Bound transport for fused native continuation authority."""

from __future__ import annotations

import json
import math
import sqlite3
import time
import uuid
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast

from .mdm.runtime_request import runtime_answer
from .native_runner_authority import native_runner_authority

if TYPE_CHECKING:
    from .continuation_contract import ContinuationAction, ContinuationOffer, ContinuationResult

_WAITS_KEY = "codex_hook_waits_for_browser_approval"
_PROCESS_KEY = "codex_browser_wait_process"
_METADATA_TEXT_KEYS = (
    "codex_browser_wait_deadline_at",
    "browser_wait_deadline_at",
    "hook_event_name",
    "event",
    "workspace",
)


def application_projection(op: str, *, guard_home: Path | None = None, **fields: object) -> dict[str, Any]:
    payload = native_runner_authority("continuation_application", {"op": op, **fields}, guard_home=guard_home)
    if "error" in payload:
        raise ValueError(payload["error"])
    return payload


class LiveHookTarget(NamedTuple):
    wait_deadline: datetime | None
    process_unavailable: bool


def live_hook_target_args(operation: Mapping[str, object] | None, metadata: Mapping[str, object]) -> dict[str, object]:
    declared = metadata.get(_WAITS_KEY) is True
    identity = metadata.get(_PROCESS_KEY)
    without_identity: dict[str, object] = {"operation": None, "metadata": {_WAITS_KEY: declared}}
    if not isinstance(identity, Mapping) or (operation is None and not declared):
        return without_identity
    facts = {key: value for key in _METADATA_TEXT_KEYS if isinstance(value := metadata.get(key), str)}
    carrier: dict[str, object] = {
        "operation": None
        if operation is None
        else {
            key: value for key in ("status", "updated_at", "created_at") if isinstance(value := operation.get(key), str)
        },
        "metadata": {**facts, _WAITS_KEY: declared, _PROCESS_KEY: dict(identity)},
    }
    try:
        json.dumps(carrier, allow_nan=False, ensure_ascii=False).encode()
    except (TypeError, ValueError):
        return without_identity
    return carrier


def native_live_hook_target(
    guard_home: Path,
    *,
    operation: Mapping[str, object] | None = None,
    metadata: Mapping[str, object],
) -> LiveHookTarget:
    """Read the resident's Codex continuation target facts."""
    declared = metadata.get(_WAITS_KEY) is True
    fallback = LiveHookTarget(None, declared)
    identity = metadata.get(_PROCESS_KEY)
    if not isinstance(identity, Mapping) or (operation is None and not declared):
        return fallback
    try:
        answer = native_runner_authority(
            "codex_live_hook_target",
            live_hook_target_args(operation, metadata),
            guard_home=guard_home,
        )
        unavailable = answer.get("process_unavailable")
        deadline_text = answer["wait_deadline"]
        if not isinstance(unavailable, bool) or (deadline_text is not None and not isinstance(deadline_text, str)):
            return fallback
        deadline = datetime.fromisoformat(deadline_text) if deadline_text is not None else None
        if deadline is not None and deadline.utcoffset() is None:
            return fallback
    except (KeyError, TypeError, ValueError):
        return fallback
    return LiveHookTarget(deadline, unavailable)


def parse_aware_timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("continuation_time_invalid") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("continuation_time_invalid")
    return parsed.astimezone(timezone.utc)


def offer_hash(offer: ContinuationOffer) -> str:
    return continuation_authority("identity", offer=offer_wire(offer))["offer_hash"]


def continuation_payload(offer: ContinuationOffer, result: ContinuationResult, *, replayed: bool) -> dict[str, object]:
    return project(offer, result)["replayed_payload" if replayed else "payload"]


def _wire(value: object) -> object:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {key: _wire(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_wire(item) for item in value]
    return value


def offer_wire(offer: ContinuationOffer) -> dict[str, Any]:
    return cast(dict[str, Any], _wire(asdict(offer)))


def offer_dto(value: Mapping[str, Any]) -> ContinuationOffer:
    from .continuation_contract import ContinuationOffer

    fields = dict(value)
    if fields["wait_deadline"] is not None:
        fields["wait_deadline"] = datetime.fromisoformat(fields["wait_deadline"])
    return ContinuationOffer(**fields)


def result_wire(result: ContinuationResult) -> dict[str, Any]:
    return cast(dict[str, Any], _wire(asdict(result)))


def result_dto(value: object) -> ContinuationResult | None:
    from .continuation_contract import ContinuationResult

    if value is None:
        return None
    fields = dict(cast(Mapping[str, Any], value))
    fields["completed_at"] = datetime.fromisoformat(fields["completed_at"])
    return ContinuationResult(**fields)


def wait_for_claim_result(
    guard_home: Path,
    store_path: Path,
    claim_request_id: str,
    offer: ContinuationOffer,
    action: ContinuationAction,
    *,
    deadline: float,
) -> tuple[bool, ContinuationResult | None]:
    request_id = uuid.uuid4().hex

    def request() -> dict[str, object] | None:
        # Leave time for the subprocess to return its last observation.
        budget_ms = min(500, int((deadline - time.monotonic()) * 1_000) - 30)
        if budget_ms <= 0:
            return None
        return {
            "schema": "guard-continuation-claim-wait-request.v1",
            "request_id": request_id,
            "guard_home": str(guard_home),
            "store_path": str(store_path),
            "claim_request_id": claim_request_id,
            "offer": offer_wire(offer),
            "action": action,
            "wait_ms": budget_ms,
        }

    response = runtime_answer(
        "continuation-claim-wait-v1", "continuation-claim-wait", request, deadline=deadline, output_limit=64 * 1024
    )
    if (
        response is None
        or response.get("schema") != "guard-continuation-claim-wait-result.v1"
        or response.get("request_id") != request_id
        or "result" not in response
    ):
        return False, None
    return True, result_dto(response["result"])


def continuation_authority(call: str, *, guard_home: Path | None = None, **args: Any) -> dict[str, Any]:
    carrier = {"call": call, **args}
    for field, marker in (("operation", "operation_metadata_nonfinite"), ("operation_update", "metadata_nonfinite")):
        operation = carrier.get(field)
        if isinstance(operation, Mapping) and isinstance(operation.get("metadata"), Mapping):
            normalized, nonfinite = _metadata_carrier(operation["metadata"])
            carrier[field] = {**operation, "metadata": normalized}
            carrier[marker] = nonfinite
    if call.startswith("store_") and guard_home is not None:
        carrier["guard_home"] = str(guard_home)
    kind = {
        "store_finalize_current": "continuation_store_finalize",
        "store_coordinate": "continuation_store_coordinate",
    }.get(call, "continuation_authority")
    result = native_runner_authority(kind, carrier, guard_home)
    projected = result.get("operation_update")
    if isinstance(projected, dict) and isinstance(projected.get("metadata"), dict):
        metadata = projected["metadata"]
        for path, token in carrier.get("operation_metadata_nonfinite", []):
            parent = metadata
            try:
                for key in path[:-1]:
                    parent = parent[key]
                if path and parent[path[-1]] is None:
                    parent[path[-1]] = json.loads(token)
            except (KeyError, IndexError, TypeError):
                continue
    exception_type = {
        "RuntimeError": RuntimeError,
        "ValueError": ValueError,
        "MemoryError": MemoryError,
        "sqlite3.IntegrityError": sqlite3.IntegrityError,
        "sqlite3.DatabaseError": sqlite3.DatabaseError,
        "sqlite3.OperationalError": sqlite3.OperationalError,
        "sqlite3.InternalError": sqlite3.InternalError,
        "sqlite3.DataError": sqlite3.DataError,
        "sqlite3.InterfaceError": sqlite3.InterfaceError,
    }.get(result.get("exception", ""))
    if exception_type is not None:
        error = exception_type(result["error"])
        code, prefix = result.get("sqlite_errorcode"), result.get("sqlite_errorname_prefix")
        if isinstance(error, sqlite3.Error) and isinstance(code, int) and isinstance(prefix, str):
            name = next(
                (
                    name
                    for name, value in vars(sqlite3).items()
                    if value == code and (name == prefix or name.startswith(prefix + "_"))
                ),
                "unknown",
            )
            vars(error).update(sqlite_errorcode=code, sqlite_errorname=name)
        raise error
    return result


def _metadata_carrier(value: object) -> tuple[object, list[tuple[list[str | int], str]]]:
    """Carry legacy metadata the strict UTF-8 envelope cannot hold as JSON literals.

    Nonfinite floats travel as their ``json.dumps`` token and strings holding a
    lone surrogate as their ASCII-escaped ``json.dumps`` literal, so the native
    writer persists the bytes the Python store wrote.
    """
    nonfinite: list[tuple[list[str | int], str]] = []

    def normalize(item: Any, path: list[str | int]) -> Any:
        if isinstance(item, float) and not math.isfinite(item):
            if math.isnan(item):
                token = "NaN"
            elif item > 0:
                token = "Infinity"
            else:
                token = "-Infinity"
            nonfinite.append((path, token))
            return None
        if isinstance(item, str) and not _utf8_encodable(item):
            nonfinite.append((path, json.dumps(item)))
            return None
        if isinstance(item, Mapping):
            return {key: normalize(nested, [*path, key]) for key, nested in item.items()}
        if isinstance(item, (list, tuple)):
            return [normalize(nested, [*path, index]) for index, nested in enumerate(item)]
        return item

    return normalize(value, []), nonfinite


def _utf8_encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def project(
    offer: ContinuationOffer,
    result: ContinuationResult,
    *,
    operation: Mapping[str, object] | None = None,
    request_id: str = "",
    action: str = "allow_once",
    now: str = "",
    guard_home: Path | None = None,
) -> dict[str, Any]:
    if operation is None and not request_id and action == "allow_once" and not now and guard_home is None:
        carrier = json.dumps(
            {"offer": offer_wire(offer), "result": result_wire(result)},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return deepcopy(_public_projection(carrier))
    return continuation_authority(
        "project",
        offer=offer_wire(offer),
        result=result_wire(result),
        operation=operation,
        request_id=request_id,
        action=action,
        now=now,
        guard_home=guard_home,
    )


@lru_cache(maxsize=128)
def _public_projection(carrier: str) -> dict[str, Any]:
    """Reuse one bound pure projection for the immutable public carrier pair."""
    return continuation_authority(
        "project",
        **json.loads(carrier),
        operation=None,
        request_id="",
        action="allow_once",
        now="",
    )

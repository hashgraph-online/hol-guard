"""Resident bridge for changed-identity local CLI re-allow effects.

Rust owns the approval-hint lookup, stale-identity check, authority revision
fence, command-state-preserving grant write and pending-sibling selector. This
module transports the typed request and validates the bound answer. Approval
gate checks and continuation text remain in the approval presentation layer.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from . import store_storage_gate
from .native_context import ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_store_policy import _payload

if TYPE_CHECKING:
    from .store import GuardStore

LOCAL_CLI_REALLOW_FEATURE = "local-cli-reallow-v1"
_REQUEST_SCHEMA = "guard-local-cli-reallow-request.v1"
_RESULT_SCHEMA = "guard-local-cli-reallow-result.v1"
_MAX_REQUEST_BYTES = 256 * 1024
_TIMEOUT_SECONDS = 10.0
UNAVAILABLE = "native_local_cli_reallow_unavailable"


class LocalCliReallowUnavailableError(ValueError):
    """The resident could not apply or plan the changed-CLI effect."""

    def __init__(self, code: str = UNAVAILABLE) -> None:
        super().__init__(code)


def native_local_cli_reallow(
    store: GuardStore,
    *,
    phase: str,
    request_id: str,
    now: str,
    cli_id: str | None = None,
    identity_hash: str | None = None,
    expected_revision: int | None = None,
) -> dict[str, object]:
    """Run one resident changed-CLI phase and return its validated payload."""

    guard_home = Path(store.guard_home)
    store_path = Path(store.path)
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": request_id,
        "store_path": str(store_path),
        "guard_home": str(guard_home),
        "busy_timeout_ms": 10_000,
        "phase": phase,
        "now": now,
    }
    if cli_id is not None:
        request["cli_id"] = cli_id
    if identity_hash is not None:
        request["identity_hash"] = identity_hash
    if expected_revision is not None:
        request["expected_revision"] = expected_revision
    if not ensure_resident_prerequisite(guard_home, store=store):
        raise LocalCliReallowUnavailableError
    try:
        with store_storage_gate.hold_storage_gate(guard_home, exclusive=phase == "reallow"):
            response = _resident_request(
                operation="local_cli_reallow",
                request=request,
                guard_home=guard_home,
                timeout_seconds=_TIMEOUT_SECONDS,
                required_feature=LOCAL_CLI_REALLOW_FEATURE,
                response_schema=_RESULT_SCHEMA,
                max_request_bytes=_MAX_REQUEST_BYTES,
                record_success=False,
            )
    except (OSError, RuntimeError, TypeError, ValueError):
        raise LocalCliReallowUnavailableError from None
    payload = _payload(
        response,
        request,
        guard_home,
        failure_reason="native_local_cli_reallow_binding",
        payload_validator=lambda value: _phase_payload_valid(value, phase),
        bound_error_failure_codes={"native_local_cli_reallow_store_unavailable"},
    )
    if payload is None:
        raise LocalCliReallowUnavailableError
    if phase == "reallow":
        return _reallow_payload(payload)
    if phase == "siblings":
        return _sibling_payload(payload)
    raise LocalCliReallowUnavailableError


def _phase_payload_valid(payload: dict[str, object], phase: str) -> bool:
    try:
        if phase == "reallow":
            _reallow_payload(payload)
        elif phase == "siblings":
            _sibling_payload(payload)
        else:
            return False
    except LocalCliReallowUnavailableError:
        return False
    return True


def _reallow_payload(payload: Mapping[str, object]) -> dict[str, object]:
    status = payload.get("status")
    if status == "unchanged" and set(payload) == {"status"}:
        return {"status": "unchanged"}
    if status != "allowed" or set(payload) != {
        "status",
        "cli_id",
        "identity_hash",
        "revision",
        "command_states",
    }:
        raise LocalCliReallowUnavailableError
    if not all(isinstance(payload.get(key), str) for key in ("cli_id", "identity_hash")):
        raise LocalCliReallowUnavailableError
    revision = payload.get("revision")
    states = payload.get("command_states")
    if type(revision) is not int or revision < 0 or not isinstance(states, dict):
        raise LocalCliReallowUnavailableError
    if not all(isinstance(key, str) and isinstance(value, str) for key, value in states.items()):
        raise LocalCliReallowUnavailableError
    return dict(payload)


def _sibling_payload(payload: Mapping[str, object]) -> dict[str, object]:
    status = payload.get("status")
    if status == "ready" and set(payload) == {"status", "request_ids"}:
        request_ids = payload.get("request_ids")
        if isinstance(request_ids, list) and all(isinstance(value, str) for value in request_ids):
            return {"status": "ready", "request_ids": list(request_ids)}
    if status == "skipped" and set(payload) == {"status", "reason", "request_ids"}:
        request_ids = payload.get("request_ids")
        if payload.get("reason") == "local_cli_revision_changed" and request_ids == []:
            return {
                "status": "skipped",
                "reason": "local_cli_revision_changed",
                "request_ids": [],
            }
    raise LocalCliReallowUnavailableError


__all__ = [
    "LocalCliReallowUnavailableError",
    "native_local_cli_reallow",
]

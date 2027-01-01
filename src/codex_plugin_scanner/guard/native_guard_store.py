"""Request-path persistence over ``guard.db`` owned by the native resident.

The resident opens the store, runs one named method in a single SQLite
transaction (same busy timeout, WAL and cache pragmas as the Python
connection), finalizes trigger-written outbox payload hashes, commits, and
reports the outbox generation when rows changed. Python keeps only the
process-local concerns around it: the storage-access gate, fatal-store
recovery, wake notification, wall-clock timestamps, and DTO shaping.

A resident that is unavailable, replies unbound, or violates the contract
never yields a silent default: the call raises ``NativeGuardStoreUnavailable``,
a ``sqlite3.OperationalError`` so existing store-failure handling applies.
"""

from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict, TypeVar, cast
from uuid import uuid4

from .native_context import _canonical_request_sha256, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_resident_prerequisite_reason import prerequisite_unavailable_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus

GUARD_STORE_FEATURE = "guard-store-v1"
HEADLESS_RECEIPT_FEATURE = "guard-store-headless-receipt-v1"
HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE = "guard-store-headless-bound-launcher-v1"
# Process-local sentinel; no native JSON object can compare identical to it.
HEADLESS_RECEIPT_UNSUPPORTED = object()
CONSUMER_HISTORY_FEATURE = "guard-store-consumer-history-v1"
CONSUMER_PERSISTENCE_FEATURE = "guard-store-consumer-artifact-persistence-v1"
CONSUMER_PERSISTENCE_UNSUPPORTED = object()
POLICY_CLAIM_BINDING_FEATURE = "guard-store-policy-claim-binding-v1"
POLICY_PROJECTION_FEATURE = "guard-store-policy-decision-projection-v1"
CLOUD_CLI_STATUS_FEATURE = "guard-store-cloud-cli-status-v1"
WORKSPACE_ASSESSMENT_SUMMARY_FEATURE = "guard-store-workspace-assessment-summary-v1"
_POLICY_PROJECTION_METHODS = frozenset({"policy_decision_projection_plan", "policy_decision_projection"})
GUARD_STORE_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_REQUEST_SCHEMA = "guard-store-request.v1"
_RESULT_SCHEMA = "guard-store-result.v1"
_ENVELOPE_SLACK_BYTES = 4096
# Argument names whose values the request digest never covers.
_UNDIGESTED_ARGS = frozenset({"integrity_key_b64"})
_CODE = re.compile(r"^native_guard_store_[a-z_]{1,48}$")
_SQLITE_ERROR, _SQLITE_BUSY, _SQLITE_IOERR, _SQLITE_CORRUPT = 1, 5, 10, 11


class NativeGuardStoreUnavailable(sqlite3.OperationalError):
    """The resident gave no authoritative answer; delivery can be uncertain."""

    reason: str = "native_guard_store_unavailable"
    missing_transport_frame: bool = False
    uncertain_frame: bool = False


class _TransportObservers(TypedDict, total=False):
    on_send: Callable[[], None]
    on_response: Callable[[], None]
    on_uncertain_response: Callable[[], None]


_DatabaseErrorT = TypeVar("_DatabaseErrorT", bound=sqlite3.DatabaseError)


def _failure(error: _DatabaseErrorT, code: int) -> _DatabaseErrorT:
    setattr(error, "sqlite_errorcode", code)  # noqa: B010
    return error


def _unavailable(reason: str) -> NativeGuardStoreUnavailable:
    error = NativeGuardStoreUnavailable(f"Guard store native runtime unavailable ({reason}).")
    error.reason = reason
    return _failure(error, _SQLITE_ERROR)


def _validate_cloud_cli_status_envelope(response: Mapping[str, object]) -> None:
    required = {"schema", "request_id", "request_sha256", "status", "code", "payload"}
    # GuardStoreResultV1 serializes a generation only after a mutation.
    if response.get("schema") != _RESULT_SCHEMA or set(response) not in (required, required | {"outbox_generation"}):
        raise _unavailable("native_guard_store_response_invalid")


def _valid_cloud_cli_status_error(code: object, payload: object, generation: object) -> bool:
    # The current and isolated mixed-resident paths both encode StoreError
    # as a fixed code, a message object and no outbox generation.
    return (
        isinstance(code, str)
        and code
        in {
            "native_guard_store_value_error",
            "native_guard_store_integrity_error",
            "native_guard_store_runtime_error",
            "native_guard_store_invalid",
            "native_guard_store_busy",
            "native_guard_store_sqlite_corrupt",
            "native_guard_store_sqlite_io",
            "native_guard_store_sqlite_error",
        }
        and isinstance(payload, dict)
        and set(payload) == {"message"}
        and isinstance(payload["message"], str)
        and generation is None
    )


def _validated_cloud_cli_status(result: object, *, managed: object, now: object) -> dict[str, object]:
    if (
        type(managed) is not bool
        or not isinstance(now, str)
        or not isinstance(result, dict)
        or set(result) != {"generated_at", "last_sync_at", "fleet_posture"}
        or result["generated_at"] != now
        or (result["last_sync_at"] is not None and not isinstance(result["last_sync_at"], str))
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    posture = result["fleet_posture"]
    if (
        not isinstance(posture, dict)
        or set(posture) != {"reporting", "managed", "opt_out_ignored", "full_inventory_requested", "last_sent"}
        or posture["reporting"] not in ("full", "minimal")
        or posture["managed"] is not managed
        or type(posture["opt_out_ignored"]) is not bool
        or type(posture["full_inventory_requested"]) is not bool
        or (managed and posture["reporting"] != "full")
        or (not managed and posture["opt_out_ignored"])
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    last = posture["last_sent"]
    if last is not None and (
        not isinstance(last, dict)
        or set(last)
        != {
            "sent_at",
            "inventory_mode",
            "inventory_digest",
            "inventory_items_tracked",
            "payload_bytes",
            "client_version",
            "tools",
            "policy_status",
            "policy_bundle_version",
        }
        or not isinstance(last["tools"], dict)
    ):
        raise _unavailable("native_guard_store_cloud_cli_status_invalid")
    return result


def _valid_workspace_summary(payload: object, now: object) -> bool:
    if payload == {"kind": "legacy_projection_required"}:
        return True
    if not isinstance(payload, dict) or set(payload) != {"kind", "answer"} or payload["kind"] != "summary":
        return False
    answer = payload["answer"]
    if not isinstance(answer, dict):
        return False
    if answer == {"payload": None}:
        return True
    body = answer.get("payload")
    digest = answer.get("digest")
    return (
        set(answer) == {"payload", "digest"}
        and isinstance(digest, str)
        and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
        and isinstance(body, dict)
        and set(body) == {"schemaVersion", "generatedAt", "worktrees"}
        and body["schemaVersion"] == "guard.workspace-assessment-sync.v1"
        and body["generatedAt"] == now
        and isinstance(body["worktrees"], list)
    )


def unavailable_outbox_status(error: NativeGuardStoreUnavailable) -> dict[str, object]:
    """Report the Review outbox as unavailable; never a locally computed answer.

    The outbox lives behind the native resident. When it cannot answer, status
    surfaces say so explicitly instead of reporting zeroes or a stale snapshot.
    """

    return {
        "outbox_available": False,
        "unavailable_reason": error.reason,
        "state": "unavailable",
        "binding_state": "unavailable",
        "binding_hint": "The native Guard runtime is unavailable, so the Review outbox cannot be read.",
    }


def _raise_for_code(code: object, payload: object) -> None:
    message = payload.get("message") if isinstance(payload, dict) else None
    text = message if isinstance(message, str) else "Guard store operation failed."
    if code == "native_guard_store_value_error":
        raise ValueError(text)
    if code == "native_guard_store_runtime_error":
        raise RuntimeError(text)
    if code == "native_guard_store_integrity_error":
        raise sqlite3.IntegrityError(text)
    if code == "native_guard_store_busy":
        raise _failure(sqlite3.OperationalError("database is locked"), _SQLITE_BUSY)
    if code == "native_guard_store_sqlite_corrupt":
        raise _failure(sqlite3.DatabaseError("database disk image is malformed"), _SQLITE_CORRUPT)
    if code == "native_guard_store_sqlite_io":
        raise _failure(sqlite3.OperationalError("disk I/O error"), _SQLITE_IOERR)
    if code == "native_guard_store_sqlite_error":
        raise _failure(sqlite3.OperationalError(text), _SQLITE_ERROR)
    reason = code if isinstance(code, str) and _CODE.fullmatch(code) else "native_guard_store_unavailable"
    if code == "native_guard_store_invalid" and isinstance(message, str) and _CODE.fullmatch(message):
        # The resident names the contract violation; keep it for diagnostics.
        reason = message
    raise _unavailable(reason)


def _digest_material(request: Mapping[str, object]) -> dict[str, object]:
    """``request`` without the argument values the digest must never cover.

    A policy-integrity key travels in ``args``; the resident drops the same
    names before it digests the request, so a reply, log or diagnostic that
    carries ``request_sha256`` reveals nothing about the key.
    """

    args = request.get("args")
    if not isinstance(args, Mapping):
        return dict(request)
    cleaned_args = dict(args)
    changed = False
    for name in _UNDIGESTED_ARGS:
        if name in cleaned_args:
            cleaned_args.pop(name)
            changed = True
    nested = cleaned_args.get("args")
    if request.get("method") == "hook_review_pause_effect" and isinstance(nested, Mapping):
        cleaned_nested = dict(nested)
        for name in _UNDIGESTED_ARGS:
            if name in cleaned_nested:
                cleaned_nested.pop(name)
                changed = True
        if cleaned_nested != nested:
            cleaned_args["args"] = cleaned_nested
    if not changed:
        return dict(request)
    return {**request, "args": cleaned_args}


def native_guard_store_call(
    *,
    store_path: Path,
    guard_home: Path,
    source: str,
    method: str,
    args: Mapping[str, object],
    deadline_monotonic: float,
    busy_timeout_seconds: float | None = None,
    prerequisite_store: Any | None = None,
    selected_runtime_status: NativeRuntimeStatus | None = None,
) -> tuple[Any, int | None]:
    """Run one store method in the resident; return ``(payload, outbox_generation)``.

    ``deadline_monotonic`` is the caller's operation deadline, fixed before any
    storage-gate wait. The remaining budget is recomputed here, after startup
    work, and bounds both the SQLite busy timeout and the transport wait, so the
    call never outlasts the caller's deadline.

    ``prerequisite_store`` is the caller's own open store. The resident's
    verifier key is derived from the policy-integrity master, so provisioning it
    from any other store would write a key the caller's rows cannot be verified
    against; callers that have a store pass it rather than let one be opened.
    """

    projection = method in _POLICY_PROJECTION_METHODS
    claim_binding = method == "policy_claim_bundle_binding"
    cloud_cli_status = method == "cloud_cli_status"
    workspace_summary = method == "workspace_assessment_summary"
    consumer_persistence = method == "record_consumer_artifact_persistence"
    # These read-only methods must not mint the master signing key as a
    # side effect of transport preparation. A lost verifier fails the call.
    if projection or claim_binding:
        prerequisite_ready = ensure_resident_prerequisite(guard_home, store=prerequisite_store, provision=False)
    else:
        prerequisite_ready = ensure_resident_prerequisite(guard_home, store=prerequisite_store)
    if not prerequisite_ready:
        raise _unavailable(prerequisite_unavailable_code("native_guard_store_prerequisite_unavailable", guard_home))
    remaining_seconds = deadline_monotonic - time.monotonic()
    if remaining_seconds <= 0:
        raise TimeoutError("Guard storage operation deadline expired.")
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"guard-store-{uuid4().hex}",
        "store_path": str(store_path),
        "guard_home": str(guard_home),
        "method": method,
        "source": source,
        "busy_timeout_ms": max(
            1,
            int(
                (remaining_seconds if busy_timeout_seconds is None else min(remaining_seconds, busy_timeout_seconds))
                * 1000
            ),
        ),
        "args": dict(args),
    }
    try:
        digest = "sha256:" + _canonical_request_sha256(_digest_material(request))
    except (TypeError, ValueError):
        raise _unavailable("native_guard_store_request_invalid") from None
    remaining_seconds = deadline_monotonic - time.monotonic()
    if remaining_seconds <= 0:
        raise TimeoutError("Guard storage operation deadline expired.")
    # One status serves the request and the health record: resolving it walks
    # and stats the runtime path, and every store call pays for it.
    runtime_status = native_runtime_status() if selected_runtime_status is None else selected_runtime_status
    if selected_runtime_status is not None:
        from .native_runtime_request_scope import _status_binary_unchanged

        if not _status_binary_unchanged(runtime_status):
            raise _unavailable("native_guard_store_unavailable")
    if projection and (
        runtime_status.capabilities is None or GUARD_STORE_FEATURE not in runtime_status.capabilities.features
    ):
        raise _unavailable("native_guard_store_policy_projection_unavailable")
    required_feature = POLICY_PROJECTION_FEATURE if projection else GUARD_STORE_FEATURE
    if workspace_summary:
        capabilities = runtime_status.capabilities
        if (
            runtime_status.identity is None
            or not runtime_status.available
            or not runtime_status.compatible
            or capabilities is None
            or GUARD_STORE_FEATURE not in capabilities.features
        ):
            raise _unavailable("native_guard_store_unavailable")
        if WORKSPACE_ASSESSMENT_SUMMARY_FEATURE not in capabilities.features:
            # The selected old runtime did not accept the new method. No IPC
            # or new launch has occurred; keep its existing summary route.
            return {"kind": "legacy_projection_required"}, None
        required_feature = WORKSPACE_ASSESSMENT_SUMMARY_FEATURE
    elif claim_binding:
        required_feature = POLICY_CLAIM_BINDING_FEATURE
    elif cloud_cli_status:
        required_feature = CLOUD_CLI_STATUS_FEATURE
        capabilities = runtime_status.capabilities
        if capabilities is None or GUARD_STORE_FEATURE not in capabilities.features:
            raise _unavailable("native_guard_store_unavailable")
    elif method == "record_headless_receipt":
        required_feature = HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE
        capabilities = runtime_status.capabilities
        if (
            capabilities is None
            or GUARD_STORE_FEATURE not in capabilities.features
            or HEADLESS_RECEIPT_FEATURE not in capabilities.features
        ):
            raise _unavailable("native_guard_store_unavailable")
    elif consumer_persistence:
        required_feature = CONSUMER_PERSISTENCE_FEATURE
        capabilities = runtime_status.capabilities
        if (
            runtime_status.identity is None
            or capabilities is None
            or not {GUARD_STORE_FEATURE, CONSUMER_PERSISTENCE_FEATURE, HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE}
            <= set(capabilities.features)
        ):
            raise _unavailable("native_guard_store_unavailable")
    elif method == "consumer_artifact_history":
        required_feature = CONSUMER_HISTORY_FEATURE
        capabilities = runtime_status.capabilities
        if capabilities is None or GUARD_STORE_FEATURE not in capabilities.features:
            raise _unavailable("native_guard_store_unavailable")
    attempted, received, uncertain = False, False, False

    def mark_attempted() -> None:
        nonlocal attempted
        attempted = True

    def mark_received() -> None:
        nonlocal received
        received = True

    def mark_uncertain() -> None:
        nonlocal uncertain
        uncertain = True

    observers: _TransportObservers = {}
    if method == "verify_workspace_fix_proposals":
        # A complete response frame is observed before schema/status decoding.
        observers = {
            "on_send": mark_attempted,
            "on_response": mark_received,
            "on_uncertain_response": mark_uncertain,
        }
    receipt = args.get("receipt")
    bound_headless = method == "record_headless_receipt" or (
        method == "add_receipt"
        and selected_runtime_status is not None
        and isinstance(receipt, Mapping)
        and receipt.get("approval_source") == "guard-cloud-headless"
    )
    selection: dict[str, Any] = {}
    if (
        (bound_headless or consumer_persistence)
        and runtime_status.identity is not None
        and runtime_status.capabilities is not None
        and (consumer_persistence or HEADLESS_RECEIPT_FEATURE in runtime_status.capabilities.features)
        and HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE in runtime_status.capabilities.features
    ):
        # The new launcher checks its loaded SHA before taking any lease or
        # frame. A same-path prior stream cannot receive this current write.
        selection["expected_runtime_sha256"] = runtime_status.identity.sha256
    response = _resident_request(
        operation="guard_store",
        request=request,
        guard_home=guard_home,
        timeout_seconds=remaining_seconds,
        required_feature=required_feature,
        response_schema=_RESULT_SCHEMA,
        max_request_bytes=GUARD_STORE_MAX_REQUEST_BYTES + _ENVELOPE_SLACK_BYTES,
        record_success=False,
        status=runtime_status,
        **selection,
        **observers,
    )
    identity = runtime_status.identity
    if (
        response is None
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        if response is not None and identity is not None:
            native_record_resident_failure(identity.sha256, guard_home, reason="native_guard_store_binding")
        error = _unavailable("native_guard_store_unavailable")
        error.missing_transport_frame = response is None and attempted and not received
        error.uncertain_frame = response is None and attempted and received and uncertain
        raise error
    status, code, payload = response.get("status"), response.get("code"), response.get("payload")
    generation = response.get("outbox_generation")
    valid_success = (
        status == "ok" and code == "ok" and (generation is None or (type(generation) is int and generation >= 0))
    )
    if consumer_persistence:
        try:
            _validate_cloud_cli_status_envelope(response)
            if status == "error":
                if not _valid_cloud_cli_status_error(code, payload, generation):
                    raise _unavailable("native_guard_store_response_invalid")
            elif not valid_success:
                raise _unavailable("native_guard_store_response_invalid")
            elif payload == "consumer_artifact_persistence_unsupported":
                if generation is not None:
                    raise _unavailable("native_guard_store_response_invalid")
                payload = CONSUMER_PERSISTENCE_UNSUPPORTED
            elif payload is not None:
                raise _unavailable("native_guard_store_response_invalid")
        except NativeGuardStoreUnavailable as error:
            if identity is not None:
                native_record_resident_failure(identity.sha256, guard_home, reason=error.reason)
            raise
    if workspace_summary:
        # The generic mixed-resident isolated-read fallback is disabled for
        # this method. Only the exact, bound, non-mutating foreign refusal
        # permits the legacy reads; malformed replies never replay.
        try:
            _validate_cloud_cli_status_envelope(response)
            # A native Read may finalize an unrelated trigger-written outbox
            # hash. Only an exact successful DTO may report that generation;
            # the store facade publishes the existing post-commit wake hint.
            if "outbox_generation" in response and (type(generation) is not int or generation < 0):
                raise _unavailable("native_guard_store_response_invalid")
            if (
                status == "error"
                and code == "native_guard_store_invalid"
                and payload == {"message": "native_guard_store_method_unknown"}
                and generation is None
            ):
                payload = {"kind": "legacy_projection_required"}
                valid_success = True
                status = "ok"
            elif status == "error":
                if not _valid_cloud_cli_status_error(code, payload, generation):
                    raise _unavailable("native_guard_store_response_invalid")
            elif not valid_success or not _valid_workspace_summary(payload, args.get("now")):
                raise _unavailable("native_guard_store_response_invalid")
        except NativeGuardStoreUnavailable as error:
            if identity is not None:
                native_record_resident_failure(identity.sha256, guard_home, reason=error.reason)
            raise
    if cloud_cli_status:
        # A bound envelope alone does not establish a usable cloud-status
        # response. Do not clear resident failures until its DTO is valid.
        try:
            _validate_cloud_cli_status_envelope(response)
            if status == "error":
                if not _valid_cloud_cli_status_error(code, payload, generation):
                    raise _unavailable("native_guard_store_response_invalid")
            elif not valid_success or generation is not None:
                raise _unavailable("native_guard_store_response_invalid")
            else:
                payload = _validated_cloud_cli_status(
                    payload, managed=args.get("managed"), now=args.get("generated_at")
                )
        except NativeGuardStoreUnavailable as error:
            if identity is not None:
                native_record_resident_failure(identity.sha256, guard_home, reason=error.reason)
            raise
    if method == "record_headless_receipt":
        from .headless_receipt_facts import validate_headless_summary

        try:
            _validate_cloud_cli_status_envelope(response)
            if status == "error":
                if not _valid_cloud_cli_status_error(code, payload, generation):
                    raise _unavailable("native_guard_store_response_invalid")
            elif not valid_success:
                raise _unavailable("native_guard_store_response_invalid")
            elif payload == "headless_receipt_unsupported":
                if generation is not None:
                    raise _unavailable("native_guard_store_response_invalid")
                # Exact authenticated foreign refusal before any old write.
                payload = HEADLESS_RECEIPT_UNSUPPORTED
            else:
                facts = args.get("facts")
                if not isinstance(facts, Mapping):
                    raise _unavailable("native_guard_store_response_invalid")
                try:
                    payload = validate_headless_summary(facts, payload)
                except (RuntimeError, KeyError, TypeError):
                    raise _unavailable("native_guard_store_response_invalid") from None
        except NativeGuardStoreUnavailable as error:
            if identity is not None:
                native_record_resident_failure(identity.sha256, guard_home, reason=error.reason)
            raise
    if identity is not None:
        native_record_resident_success(identity.sha256, guard_home)
    if status == "error":
        _raise_for_code(code, payload)
    if not valid_success:
        raise _unavailable("native_guard_store_response_invalid")
    if (
        generation is not None
        and method in {"workspace_fix_verification_pending", "verify_workspace_fix_proposals"}
        and payload == "workspace_fix_verification_unsupported"
    ):
        # Only a bound foreign unknown-method refusal with no generation
        # permits the older verifier. Never replay a reported store mutation.
        raise _unavailable("native_guard_store_response_invalid")
    if payload == "workspace_fix_verification_schema_missing" and (
        method != "workspace_fix_verification_pending" or generation is not None
    ):
        raise _unavailable("native_guard_store_response_invalid")
    if generation is not None and method == "verify_workspace_fix_proposals" and payload is False:
        # A current deferral is a non-committing result, never a reported write.
        raise _unavailable("native_guard_store_response_invalid")
    return payload, cast(int | None, generation)


__all__ = [
    "GUARD_STORE_FEATURE",
    "NativeGuardStoreUnavailable",
    "native_guard_store_call",
    "unavailable_outbox_status",
]

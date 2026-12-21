"""Resident projection of the committed hook review binding."""

from __future__ import annotations

import sqlite3
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn, cast, overload

from .native_execution import _resident_request
from .native_payload_facts import native_hook_facts_payload
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .native_store_policy import encode_key

_FEATURE = "hook-review-binding-v1"
_REQUEST_SCHEMA = "guard-hook-review-binding-request.v1"
_RESULT_SCHEMA = "guard-hook-review-binding-result.v1"
_POLICY_BINDING_SCHEMA = "guard.native-review-policy-binding.v2"


def native_hook_review_binding(
    marker: Mapping[str, object],
    business_identity: bytes,
    cli_revision: object,
    guard_home: Path,
    *,
    deadline: float | None = None,
) -> tuple[object, ...] | None:
    """Validate and project one committed binding through the resident."""

    revision = cli_revision if isinstance(cli_revision, int) and not isinstance(cli_revision, bool) else None
    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        return None
    timeout_seconds = 0.25 if deadline is None else min(0.25, deadline - time.monotonic())
    if timeout_seconds <= 0:
        return None
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"hook-review-binding-{uuid.uuid4().hex}",
        "marker": dict(marker),
        "business_identity_hex": business_identity.hex(),
        "cli_revision": revision,
    }
    try:
        response = _resident_request(
            operation="hook_review_binding",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_FEATURE,
            response_schema=_RESULT_SCHEMA,
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    token = result.get("token") if isinstance(result, Mapping) else None
    if (
        not isinstance(result, Mapping)
        or set(result) != {"request_id", "token"}
        or result.get("request_id") != request["request_id"]
        or not isinstance(token, list)
        or len(token) != 8
        or token[6] != business_identity.hex()
        or token[7] != revision
    ):
        native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_review_binding_result")
        return None
    try:
        identity = bytes.fromhex(token[6])
    except (TypeError, ValueError):
        native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_review_binding_result")
        return None
    native_record_resident_success(status.identity.sha256, guard_home)
    return (*token[:6], identity, token[7])


__all__ = ["native_hook_review_binding"]


def native_hook_review_policy_binding(
    *,
    harness: str,
    native_result: Mapping[str, object],
    verified_receipt: Mapping[str, object] | None,
    guard_home: Path,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Validate and project a review policy binding through the resident."""

    receipt_bound = isinstance(verified_receipt, Mapping) and "command_extensions" in verified_receipt
    result_bound = "command_extensions" in native_result
    if not result_bound and not receipt_bound:
        return None
    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        return None
    timeout_seconds = 0.25 if deadline is None else min(0.25, deadline - time.monotonic())
    if timeout_seconds <= 0:
        return None
    request_id = f"hook-review-policy-binding-{uuid.uuid4().hex}"
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": request_id,
        "marker": {},
        "business_identity_hex": "",
        "policy_binding": {
            "harness": harness,
            "native_result": dict(native_result),
            "verified_receipt": dict(verified_receipt) if isinstance(verified_receipt, Mapping) else {},
        },
    }
    try:
        response = _resident_request(
            operation="hook_review_binding",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_FEATURE,
            response_schema=_RESULT_SCHEMA,
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    binding = result.get("binding") if isinstance(result, Mapping) else None
    if (
        not isinstance(result, Mapping)
        or set(result) != {"request_id", "binding"}
        or result.get("request_id") != request_id
    ):
        native_record_resident_failure(
            status.identity.sha256, guard_home, reason="native_hook_review_policy_binding_result"
        )
        return None
    if binding is None:
        native_record_resident_success(status.identity.sha256, guard_home)
        return None
    if (
        not isinstance(binding, Mapping)
        or set(binding) != {"schema", "rule_digest", "runtime_identity", "command_extensions"}
        or binding.get("schema") != _POLICY_BINDING_SCHEMA
        or not isinstance(binding.get("rule_digest"), str)
        or not isinstance(binding.get("runtime_identity"), str)
        or not isinstance(binding.get("command_extensions"), Mapping)
    ):
        native_record_resident_failure(
            status.identity.sha256, guard_home, reason="native_hook_review_policy_binding_result"
        )
        return None
    native_record_resident_success(status.identity.sha256, guard_home)
    return dict(binding)


__all__.append("native_hook_review_policy_binding")


def native_review_policy_binding(
    *,
    harness: str,
    native_result: Mapping[str, object],
    verified_receipt: object,
    guard_home: Path,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Validate the native review policy domain without a hook-review facade."""

    receipt_bound = isinstance(verified_receipt, Mapping) and "command_extensions" in verified_receipt
    if "command_extensions" not in native_result and not receipt_bound:
        return None
    binding = native_hook_review_policy_binding(
        harness=harness,
        native_result=native_result,
        verified_receipt=verified_receipt if isinstance(verified_receipt, Mapping) else None,
        guard_home=guard_home,
        deadline=deadline,
    )
    if binding is None:
        raise ValueError("native_review_policy_binding_invalid")
    return binding


def _review_settle_identity(
    harness: str, artifact_id: str, tool_name: str, launch_target: str, workspace: Path | None
) -> dict[str, object]:
    return {
        "harness": harness,
        "artifact_id": artifact_id,
        "artifact_name": tool_name,
        "launch_target": launch_target,
        "workspace": str(workspace) if workspace is not None else None,
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }


def native_review_settle(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    spend: bool,
    require_confirmation: bool = False,
    claimed_saved_allow_hash: str | None = None,
    claimed_approval_request_id: str | None = None,
    peek: bool = False,
    spend_before_ms: int | None = None,
) -> str | None:
    """Settle a native review retry through the resident-owned store facade.

    With ``peek`` and no ``spend``, an approve-once allow the retry would spend
    answers ``"pending"`` and stays unspent, so a retry that can no longer
    deliver its answer in time leaves the approval for the next one. A spend
    with ``spend_before_ms``, claimed or not, is answered the same way when
    the store only reaches it after that Unix time.
    """

    claimed = claimed_saved_allow_hash is not None
    method = "settle_claimed_native_review" if claimed else "settle_native_review_reuse"
    settle = getattr(store, method, None)
    settle_call = settle if callable(settle) else None
    pause_effect = getattr(store, "native_review_pause_effect", None)
    pause_effect_call = pause_effect if callable(pause_effect) else None
    if identity is None or not (launch_target or claimed) or (settle_call is None and pause_effect_call is None):
        if require_confirmation:
            _unconfirmed_spend()
        return None
    identity_args = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
    if claimed:
        identity_args.update(
            identity=identity,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            claim_saved_approval=spend,
        )
        if spend and spend_before_ms is not None:
            identity_args["spend_before_ms"] = spend_before_ms
    else:
        identity_args.update(artifact_hash=identity, spend=spend)
        if peek and not spend:
            identity_args["peek"] = True
        if spend and spend_before_ms is not None:
            identity_args["spend_before_ms"] = spend_before_ms
    try:
        if pause_effect_call is not None:
            pause_args = identity_args
            if claimed:
                pause_args = dict(identity_args)
                pause_args["artifact_hash"] = identity
                key_material = getattr(store, "_policy_integrity_secret_material", None)
                provision_verifier = getattr(store, "_provision_resident_verifier", None)
                if callable(key_material) and callable(provision_verifier):
                    read_key = cast(Callable[..., tuple[bytes | None, str | None]], key_material)
                    provision = cast(Callable[[bytes | None], None], provision_verifier)
                    key, key_id = read_key(create=False)
                    if key is not None and key_id is not None:
                        try:
                            provision(key)
                        except NativePolicySnapshotError:
                            key = None
                        if key is not None:
                            pause_args.update(integrity_key_b64=encode_key(key), integrity_key_id=key_id)
            try:
                settled = pause_effect_call(action="reuse", method=method, args=pause_args)
            except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
                if settle_call is None or getattr(error, "reason", None) != "native_guard_store_method_unknown":
                    raise
                settled = settle_call(**identity_args)
        else:
            if settle_call is None:
                return None
            settled = settle_call(**identity_args)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        if not require_confirmation:
            return None
    else:
        if settled is None or settled in ("blocked", "allowed", "pending"):
            return settled
        if not require_confirmation:
            return None
    _unconfirmed_spend()


def _unconfirmed_spend() -> NoReturn:
    # A lost spend acknowledgement is not a confirmed empty grant. NoReturn
    # continue into the no-grant action after an uncertain store operation.
    from .native_hook_review_pause import NativeHookReviewReuseCompletionError

    raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")


def native_review_settle_claimed_payload(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    workspace: Path | None,
    identity: str,
    claimed_saved_allow_hash: str,
    claimed_approval_request_id: str | None,
    spend: bool,
    spend_before_ms: int | None = None,
    final_response: Mapping[str, object] | None = None,
) -> str | dict[str, object] | None:
    """Transport a claimed retry to Rust, which derives its identity facts."""

    settle = getattr(store, "settle_claimed_native_review_payload", None)
    if not callable(settle):
        return None
    args: dict[str, object] = {
        "harness": harness,
        # Keep the Rust-owned identity facts within the resident transport bound.
        "payload": native_hook_facts_payload(payload, harness=harness),
        "workspace": str(workspace) if workspace is not None else None,
        "identity": identity,
        "claimed_saved_allow_hash": claimed_saved_allow_hash,
        "claimed_approval_request_id": claimed_approval_request_id,
        "claim_saved_approval": spend,
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }
    if spend_before_ms is not None:
        args["spend_before_ms"] = spend_before_ms
    if final_response is not None:
        args["final_review"] = {"approval_reuse_status": final_response.get("approval_reuse_status")}
    try:
        settled = settle(**args)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return None
    if final_response is not None and settled == "unchanged":
        return "unchanged"
    if final_response is not None and isinstance(settled, dict):
        from .hook_review.hook_fail_closed import kept_for_retry

        return settled if settled == kept_for_retry(harness) else None
    return settled if settled in ("blocked", "allowed", "pending") else None


def relay_launch(workspace: Path | None, home_dir: Path | None, *, final: bool) -> dict[str, object] | None:
    """The launch a pause admission hands Guard's relay, or ``None`` when it may hand none.

    A browser call allowed here meets the relay next. Its first admission records the call's witness,
    so it carries the launch too, or the relay never gets the approved-call handoff. A pause that may
    not claim (``final`` false) answers a review the worker can still reject, so it hands none: only
    a final accepted review may authorize the relay. A claimed saved-allow retry counts as final: it
    is only peeked here, and the route spends it right after the final binding check.
    """
    if home_dir is None or not final:
        return None
    return {"workspace": workspace and str(workspace), "home_dir": str(home_dir)}


def admitted_call_payload(payload: Mapping[str, object]) -> dict[str, object]:
    return {key: payload[key] for key in ("tool_name", "tool_use_id", "tool_call_id", "toolUseId") if key in payload}


@overload
def admit_accepted_call(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    response: dict[str, object],
    relay_launch: Mapping[str, object] | None = None,
    pause_action: str | None = None,
    claim_saved_approval: bool = True,
    claimed: bool = False,
    live_result: Mapping[str, object] | None = None,
) -> dict[str, object]: ...


@overload
def admit_accepted_call(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    response: dict[str, object] | None,
    relay_launch: Mapping[str, object] | None = None,
    pause_action: str | None = None,
    claim_saved_approval: bool = True,
    claimed: bool = False,
    live_result: Mapping[str, object] | None = None,
) -> dict[str, object] | None: ...


def admit_accepted_call(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    response: dict[str, object] | None,
    relay_launch: Mapping[str, object] | None = None,
    pause_action: str | None = None,
    claim_saved_approval: bool = True,
    claimed: bool = False,
    live_result: Mapping[str, object] | None = None,
) -> dict[str, object] | None:
    """Give the resident the final review evidence before the hook returns.

    ``relay_launch`` (the launch's ``workspace`` and ``home_dir``) also hands the reviewed payload to
    the resident, which records an approved browser call for Guard's relay when the launch is
    relayed. The resident owns that decision.
    """

    from .native_hook_review_admission import admission_plan

    if response is None or "approval_reuse_status" not in response:
        return response
    direct = getattr(store, "record_native_review_admission", None)
    bridge = getattr(store, "native_review_pause_effect", None)
    legacy = getattr(store, "record_native_admitted_call", None)
    stage: dict[str, object]
    if live_result is not None:
        stage = {
            "stage": "live",
            "completed": live_result.get("completed"),
            "action": live_result.get("action"),
            "handled": live_result.get("review_admission_handled", False),
        }
    elif pause_action is not None:
        stage = {
            "stage": "pause",
            "action": pause_action,
            "claim_saved_approval": claim_saved_approval,
            "claimed": claimed,
        }
    else:
        stage = {"stage": "worker", "claim_saved_approval": claim_saved_approval}

    # No payload, approval secret or continuation enters the read-only planner.
    status = response["approval_reuse_status"]
    try:
        plan = admission_plan(
            store,
            {
                "harness": harness,
                "approval_reuse_status": status if isinstance(status, str) else None,
                "stage": stage,
                "bridge": callable(bridge),
                "direct": callable(direct),
                "legacy": callable(legacy),
            },
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return response
    routes = plan.get("routes") if plan and plan.get("ok") is True else None
    if not isinstance(routes, list) or not routes or routes[0] not in ("pause", "direct"):
        return response
    witness = {
        "harness": harness,
        "payload": admitted_call_payload(payload),
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }
    record_args = {**witness, "approval_reuse_status": status}
    if relay_launch is not None:
        record_args["relay_call"] = {**relay_launch, "payload": dict(payload)}
    for route in routes:
        try:
            if route == "pause" and callable(bridge):
                bridge(action=pause_action, method="record_native_review_admission", args=record_args)
            elif route == "direct" and callable(direct):
                direct(**record_args)
            elif route == "legacy" and callable(legacy):
                legacy(**witness)
            break
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            # Only a definitive unsupported operation can advance the plan.
            if getattr(error, "reason", None) != "native_guard_store_method_unknown":
                break
    return response


__all__ += [
    "admit_accepted_call",
    "native_review_policy_binding",
    "native_review_settle",
    "native_review_settle_claimed_payload",
]

"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import sqlite3
import time
import uuid
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import NamedTuple

from .mdm.runtime_request import runtime_answer
from .native_execution import _resident_request
from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import NativeHookAdapterError, _request_bytes
from .native_hook_review_binding import _review_settle_identity, admitted_call_payload
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .sqlite_tuning import sqlite_operation_deadline

FEATURE = "hook-review-pause-v1"
_REUSE_FALLBACK_FEATURE = "hook-review-pause-reuse-fallback-v1"
_CLI_FEATURE = "native-hook-review-pause-standalone-v1"
_PENDING_FEATURE = "native-hook-review-pause-pending-v1"
REQUEST_SCHEMA = "guard-hook-review-pause-request.v1"
RESULT_SCHEMA = "guard-hook-review-pause-result.v1"
_ACTIONS = frozenset(
    {
        "custom_block",
        "policy_binding",
        "exact_command_block",
        "saved_decision",
        "custom_response",
        "reuse",
        "containment",
        "package_response",
        "queue",
    }
)


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


class NativeHookReviewReuseCompletionError(RuntimeError):
    """The resident did not confirm the terminal review attempt."""


class PausePlan(NamedTuple):
    action: str
    without_reuse: str | None = None
    pending_response: dict[str, object] | None = None


class PausePreview(NamedTuple):
    reuse: str | None
    plan: PausePlan | None
    terminal_reuse: bool = False
    selected_without_spend: bool = False


class ReuseCompletion(NamedTuple):
    reuse: str | None
    response: dict[str, object] | None


class PauseSelection(NamedTuple):
    disposition: str
    reuse: str | None = None
    response: dict[str, object] | None = None


def terminal_review_selection(
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
    spend_before_ms: int | None,
) -> dict[str, object]:
    review: dict[str, object] = {
        "terminal_review": {
            "verdict": dict(verdict),
            "payload": dict(payload) if relay_launch is not None else admitted_call_payload(payload),
            "relay_launch": dict(relay_launch) if relay_launch is not None else None,
        }
    }
    if spend_before_ms is not None:
        review["spend_before_ms"] = spend_before_ms
    return review


def native_hook_review_pause_preview(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    inputs: Mapping[str, object],
    terminal: Mapping[str, object] | None = None,
    deadline: float | None = None,
    select_without_spend: bool = False,
    select_expired_retry: bool = False,
) -> PausePreview | PauseSelection | None:
    """Project the disposition, settling only when the host sends terminal intent."""
    effect = getattr(store, "native_review_pause_effect", None)
    if not callable(effect) or identity is None or not launch_target:
        return None
    facts = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
    facts.update(artifact_hash=identity, spend=False, peek=True)
    method = "settle_native_review_reuse"
    args = {**facts, "pause_plan": dict(inputs), "include_terminal_reuse": True}
    if select_without_spend:
        args["select_without_spend"] = True
    if select_expired_retry:
        args["select_expired_retry"] = True
        args["render_expired_retry"] = True
    if terminal is not None:
        if inputs.get("containment_receipt_only") is True:
            terminal = {**terminal, "render_containment": True}
        candidate = {**args, "terminal_selection": dict(terminal), "render_expired_retry": True}
        request = {"action": "reuse", "method": method, "args": candidate}
        try:
            if _request_bytes(request) <= GUARD_STORE_MAX_REQUEST_BYTES:
                args = candidate
        except NativeHookAdapterError:
            pass
    try:
        try:
            context = (
                sqlite_operation_deadline(deadline)
                if deadline is not None and "terminal_selection" in args
                else nullcontext()
            )
            with context:
                result = effect(action="reuse", method=method, args=args)
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            settle = getattr(store, method, None)
            if not callable(settle) or getattr(error, "reason", None) != "native_guard_store_method_unknown":
                raise
            result = settle(**facts)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        if "terminal_selection" in args:
            raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable") from None
        return PausePreview(None, None)
    if not isinstance(result, Mapping):
        if "terminal_selection" not in args or result in ("blocked", "allowed", "pending") or result is None:
            return PausePreview(result if result in ("blocked", "allowed", "pending") else None, None)
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    if select_expired_retry and set(result) == {"action", "reuse", "response"}:
        action, reuse = result["action"], result["reuse"]
        if action == "reuse" and reuse == "pending":
            completion = _reuse_completion(harness, reuse, result["response"])
            if completion is not None:
                return PauseSelection("reuse", "pending", completion.response)
        if (
            result["response"] is None
            and isinstance(action, str)
            and action in ("expired", "saved_decision", "custom_response")
            and reuse is None
        ):
            return PauseSelection(action)
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    if "terminal_selection" in args and set(result) == {"action", "reuse", "response"}:
        reuse, response = result["reuse"], result["response"]
        action = result["action"]
        if action == "reuse":
            completion = _reuse_completion(harness, reuse, response)
            if completion is not None and completion.reuse is not None:
                return PauseSelection("reuse", completion.reuse, completion.response)
        elif action in ("expired", "saved_decision", "custom_response", "containment", "package_response", "queue"):
            if reuse is None and response is None:
                return PauseSelection(action)
            if (
                action == "containment"
                and inputs.get("containment_receipt_only") is True
                and reuse is None
                and isinstance(response, dict)
                and response.get("policy_action") in ("review", "sandbox-required", "block")
                and response.get("decision", "deny") == "deny"
                and (
                    ("hookSpecificOutput" not in response and response.get("decision") == "deny")
                    or (
                        isinstance(specific := response.get("hookSpecificOutput"), dict)
                        and specific.get("permissionDecision") == "deny"
                        and specific.get("hookEventName") == "PreToolUse"
                    )
                )
                and "continue" not in response
                and "approval_reuse_status" not in response
            ):
                return PauseSelection(action, response=response)
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    return _pause_preview(result, select_without_spend=select_without_spend)


def native_hook_review_claimed_selection(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    claimed_saved_allow_hash: str,
    claimed_approval_request_id: str | None,
    inputs: Mapping[str, object],
    claim_saved_approval: bool,
    spend_before_ms: int | None,
) -> PauseSelection:
    """Request one final disposition. Never replay a possibly spent claim."""
    settle = getattr(store, "settle_claimed_native_review", None)
    if not callable(settle) or identity is None:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    facts = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
    try:
        reply = settle(
            **facts,
            identity=identity,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            claim_saved_approval=claim_saved_approval,
            spend_before_ms=spend_before_ms,
            pause_plan=inputs,
        )
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable") from None
    if not isinstance(reply, Mapping):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    preview = _pause_preview(reply)
    if preview.plan is None or preview.terminal_reuse:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    action = preview.plan.action
    return PauseSelection(action, preview.reuse if action == "reuse" else None)


def _pause_preview(result: Mapping[str, object], *, select_without_spend: bool = False) -> PausePreview:
    reuse = result.get("reuse")
    action = result.get("action")
    fallback = result.get("without_reuse")
    continuation = ("containment", "package_response", "queue")
    keys = {"reuse", "action", "without_reuse"}
    terminal_reuse = set(result) == keys | {"terminal_reuse"} and result.get("terminal_reuse") is True
    selected_without_spend = (
        select_without_spend
        and set(result) == keys | {"selected_without_spend"}
        and result.get("selected_without_spend") is True
        and reuse in (None, "blocked")
        and (reuse is None or action not in continuation)
    )
    if (
        (set(result) != keys and not terminal_reuse and not selected_without_spend)
        or reuse not in (None, "blocked", "allowed", "pending")
        or not isinstance(action, str)
        or action not in ("reuse", "saved_decision", "custom_response", *continuation)
        or (reuse == "pending" and action in continuation)
        or (action == "reuse" and (reuse is None or fallback not in continuation))
        or (action != "reuse" and fallback is not None)
    ):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    plan = PausePlan(action, fallback if isinstance(fallback, str) else None)
    return PausePreview(reuse if isinstance(reuse, str) else None, plan, terminal_reuse, selected_without_spend)


def complete_native_hook_review_reuse(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    spend_before_ms: int | None,
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
) -> ReuseCompletion | None:
    """Send one negotiated spend. A missing or malformed reply stays uncertain."""
    effect = getattr(store, "native_review_pause_effect", None)
    if not callable(effect) or identity is None or not launch_target:
        return None
    facts = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
    facts.update(artifact_hash=identity, spend=True, render_expired_retry=True)
    facts.update(terminal_review_selection(verdict, payload, relay_launch, spend_before_ms))
    request = {"action": "reuse", "method": "complete_native_review_reuse", "args": facts}
    try:
        if _request_bytes(request) > GUARD_STORE_MAX_REQUEST_BYTES:
            return None
    except NativeHookAdapterError:
        return None
    try:
        reply = effect(**request)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable") from None
    if isinstance(reply, Mapping) and set(reply) == {"reuse", "response"}:
        completion = _reuse_completion(harness, reply["reuse"], reply["response"])
        if completion is not None:
            return completion
    raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")


def _reuse_completion(harness: str, reuse: object, response: object) -> ReuseCompletion | None:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY, kept_for_retry

    if reuse is None and response is None:
        return ReuseCompletion(None, None)
    if not isinstance(reuse, str) or (delivery := PAUSE_DELIVERY["reuse"].get(reuse)) is None:
        return None
    if delivery["operation"] == "kept_for_retry":
        if response is None or (isinstance(response, dict) and response == kept_for_retry(harness)):
            return ReuseCompletion(reuse, response)
    elif isinstance(response, dict) and response.get("approval_reuse_status") == delivery["status"]:
        return ReuseCompletion(reuse, response)
    return None


def native_hook_review_pause(
    inputs: Mapping[str, object], *, guard_home: Path, deadline: float | None = None, confirmed_pending: bool = False
) -> PausePlan:
    """Return the ordered action and the resident's fallback if a reuse disappears."""

    request = {
        "schema": REQUEST_SCHEMA,
        "request_id": f"hook-review-pause-{uuid.uuid4().hex}",
        **dict(inputs),
    }
    if deadline is not None and deadline <= time.monotonic():
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    resident_sha = None
    supports_fallback = False
    pending_harness = request.get("pending_harness") if confirmed_pending else None
    if confirmed_pending:
        if request.get("reuse") != "pending":
            raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
        # The earlier store already confirmed the pending retry. Select a
        # disposition without another store call or dependence on its resident.
        response = runtime_answer(
            _PENDING_FEATURE if pending_harness is not None else _CLI_FEATURE,
            "hook-review-pause",
            request,
            deadline=deadline,
            timeout_seconds=1.0,
            output_limit=4096,
            bounded_input=True,
            allow_bundled_helper=True,
        )
    else:
        status = native_runtime_status(deadline_monotonic=deadline)
        now = time.monotonic()
        transport_deadline = min(deadline, now + 1.0) if deadline is not None else None
        timeout = 1.0 if transport_deadline is None else transport_deadline - now
        if status.identity is None or timeout <= 0:
            raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
        supports_fallback = status.capabilities is not None and _REUSE_FALLBACK_FEATURE in status.capabilities.features
        if supports_fallback:
            request["include_reuse_fallback"] = True
        response = _resident_request(
            operation="hook_review_pause",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout,
            required_feature=_REUSE_FALLBACK_FEATURE if supports_fallback else FEATURE,
            response_schema=RESULT_SCHEMA,
            max_request_bytes=64 * 1024,
            record_success=False,
            status=status,
            deadline_monotonic=transport_deadline,
        )
        if response is not None:
            resident_sha = status.identity.sha256
    result = response.get("result") if isinstance(response, Mapping) else None
    action = result.get("action") if isinstance(result, Mapping) else None
    fallback = result.get("without_reuse") if isinstance(result, Mapping) else None
    expected_keys = {"request_id", "action"}
    pending_response = None
    if pending_harness is not None and action == "reuse":
        expected_keys.add("response")
        pending_response = result.get("response") if isinstance(result, Mapping) else None
        if (
            not isinstance(pending_harness, str)
            or not isinstance(pending_response, dict)
            or _reuse_completion(pending_harness, "pending", pending_response) is None
        ):
            raise NativeHookReviewPauseError("native_hook_review_pause_malformed")
    if supports_fallback and action == "reuse":
        expected_keys.add("without_reuse")
    if (
        not isinstance(response, Mapping)
        or response.get("schema") != RESULT_SCHEMA
        or not isinstance(result, Mapping)
        or set(result) != expected_keys
        or result.get("request_id") != request["request_id"]
        or not isinstance(action, str)
        or action not in _ACTIONS
        or ("without_reuse" in expected_keys and fallback not in ("containment", "package_response", "queue"))
    ):
        if resident_sha is not None:
            native_record_resident_failure(
                resident_sha,
                guard_home,
                reason="native_hook_review_pause_malformed",
            )
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    if resident_sha is not None:
        native_record_resident_success(resident_sha, guard_home)
    return PausePlan(action, fallback if isinstance(fallback, str) else None, pending_response)


__all__ = [
    "FEATURE",
    "NativeHookReviewPauseError",
    "NativeHookReviewReuseCompletionError",
    "PausePlan",
    "PauseSelection",
    "complete_native_hook_review_reuse",
    "native_hook_review_pause",
    "native_hook_review_pause_preview",
    "terminal_review_selection",
]

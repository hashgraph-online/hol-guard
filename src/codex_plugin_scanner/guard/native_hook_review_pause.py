"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NamedTuple

from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import NativeHookAdapterError, _request_bytes
from .native_hook_review_binding import _review_settle_identity, admitted_call_payload
from .sqlite_tuning import sqlite_operation_deadline


def _reply_contract() -> dict[str, Any]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    return PAUSE_DELIVERY["replies"]


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


class NativeHookReviewReuseCompletionError(RuntimeError):
    """The resident did not confirm the terminal review attempt."""


class PausePlan(NamedTuple):
    action: str
    without_reuse: str | None = None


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
    inspection_verdict: Mapping[str, object] | None = None,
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
    candidate = None
    if select_without_spend and inspection_verdict is not None:
        from .native_context import _native_runtime_status_memo

        status = _native_runtime_status_memo()
        if (
            status.available
            and status.compatible
            and status.capabilities
            and "hook-review-inspection-response-v1" in status.capabilities.features
        ):
            candidate = {**args, "inspection_verdict": dict(inspection_verdict)}
    elif terminal is not None:
        if inputs.get("containment_receipt_only") is True:
            terminal = {**terminal, "render_containment": True}
        candidate = {**args, "terminal_selection": dict(terminal), "render_expired_retry": True}
    if candidate is not None:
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
                if deadline is not None and ("terminal_selection" in args or "inspection_verdict" in args)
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
    contract = _reply_contract()
    if not isinstance(result, Mapping):
        if isinstance(result, str) and result in contract["terminal"]["reuse"]:
            return PausePreview(result, None)
        if "terminal_selection" not in args or result is None:
            return PausePreview(None, None)
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    inspecting = "inspection_verdict" in args
    if (inspecting or select_expired_retry or "terminal_selection" in args) and set(result) == {
        "action",
        "reuse",
        "response",
    }:
        mode = "expired" if select_expired_retry else "terminal"
        replies = contract[mode]
        action, reuse, response = result["action"], result["reuse"], result["response"]
        if inspecting and (reuse not in (None, "blocked") or action == "expired"):
            raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
        if action == "reuse" and reuse in replies["reuse"]:
            completion = _reuse_completion(harness, reuse, response)
            if completion is not None:
                return PauseSelection("reuse", completion.reuse, completion.response)
        elif isinstance(action, str) and action in replies["empty"] and reuse is None:
            if response is None:
                return PauseSelection(action)
            if (
                action == "containment"
                and inputs.get("containment_receipt_only") is True
                and isinstance(response, dict)
                and _matches_review_response(response, contract["receipt"])
            ):
                return PauseSelection(action, response=response)
        if inspecting or select_expired_retry:
            raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    return _pause_preview(result, inputs, select_without_spend=select_without_spend)


def _matches_review_response(response: dict[str, object], contract: Mapping[str, Any]) -> bool:
    if not response.keys() >= contract["required"].keys():
        return False
    for field, values in (contract["required"] | contract["optional"]).items():
        if field in response:
            value = response[field]
            if not any(type(value) is type(expected) and value == expected for expected in values):
                return False
    decision = contract["decision"]
    if "hookSpecificOutput" not in response:
        return response.get("decision") == decision
    specific = response["hookSpecificOutput"]
    return (
        response.get("decision", decision) == decision
        and isinstance(specific, dict)
        and all(specific.get(key) == value for key, value in contract["specific"].items())
    )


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
    preview = _pause_preview(reply, inputs)
    if preview.plan is None or preview.terminal_reuse:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    action = preview.plan.action
    return PauseSelection(action, preview.reuse if action == "reuse" else None)


def pause_actions(inputs: Mapping[str, object]) -> tuple[str, str]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    flags = [inputs.get(field) for field in PAUSE_DELIVERY["fields"]]
    if all(isinstance(value, bool) for value in flags):
        for row, (absent, present) in PAUSE_DELIVERY["rows"]:
            if row == flags:
                return absent, present
    raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")


def dispatch_claimed_review(
    send: Callable[[str, Mapping[str, object]], object],
    args: dict[str, object],
    inputs: Mapping[str, object],
) -> object:
    """Negotiate before the only store call, including for audited reads."""
    from .native_context import _native_runtime_status_memo
    from .native_hook_availability import projected_route

    wire = _reply_contract()["lookup"]
    facts = {"claim_saved_approval": args["claim_saved_approval"]}
    if facts["claim_saved_approval"] is False and "spend_before_ms" not in args:
        status = _native_runtime_status_memo()
        caps = status.capabilities
        if status.available and status.compatible and status.identity is not None and caps is not None:
            facts["version"] = caps.runtime_version
            facts.update({name: name in caps.features for name in wire["features"]})
    route = projected_route(wire["route"], facts, {"$deadline": "spend_before_ms" in args})
    if route == "plan":
        return send(wire[route], args)
    if route == "scalar":
        absent, _ = pause_actions(inputs)
        del args["pause_plan"]
        outcome = send(wire[route], args)
        for reply in wire["responses"][absent]:
            if reply["reuse"] == outcome:
                return dict(reply)
    raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")


def _pause_preview(
    result: Mapping[str, object], inputs: Mapping[str, object], *, select_without_spend: bool = False
) -> PausePreview:
    replies = _reply_contract()
    reuse = result.get("reuse")
    absent, _ = pause_actions(inputs)
    action, fallback = replies["previews"][absent][int(reuse is not None)]
    expected = {"action": action, "reuse": reuse, "without_reuse": fallback}
    for marker, outcomes, (terminal, inspected) in replies["markers"]:
        if reuse not in outcomes or (inspected and not select_without_spend):
            continue
        if marker is not None and result.get(marker) is not True:
            continue
        if result == (expected if marker is None else {**expected, marker: True}):
            return PausePreview(
                reuse if isinstance(reuse, str) else None, PausePlan(action, fallback), terminal, inspected
            )
    raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")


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
    elif isinstance(response, dict) and _matches_review_response(response, delivery):
        return ReuseCompletion(reuse, response)
    return None


__all__ = [
    "NativeHookReviewPauseError",
    "NativeHookReviewReuseCompletionError",
    "PausePlan",
    "PauseSelection",
    "complete_native_hook_review_reuse",
    "native_hook_review_pause_preview",
    "terminal_review_selection",
]

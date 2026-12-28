"""Select the approval continuation and settle only the chosen reuse."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TypedDict

from ..native_hook_availability import projected_route
from ..native_hook_review_pause import (
    NativeHookReviewPauseError,
    PausePreview,
    PauseSelection,
    complete_native_hook_review_reuse,
    native_hook_review_claimed_selection,
    native_hook_review_pause_preview,
    pause_actions,
    terminal_review_selection,
)
from ..native_payload_facts import ReviewPayloadFacts
from .hook_fail_closed import PAUSE_DELIVERY, kept_for_retry

_HANDOFF = PAUSE_DELIVERY["handoff"]
_SELECTION = {tuple(flags): route for flags, route in _HANDOFF["selection"]}


class _ReuseIdentity(TypedDict):
    harness: str
    tool_name: str
    artifact_id: str
    launch_target: str
    workspace: Path | None
    identity: str | None


def require_review_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Native approval review deadline expired")


def select_review_pause(
    store: object,
    *,
    harness: str,
    facts: ReviewPayloadFacts,
    workspace: Path | None,
    identity: str | None,
    deadline: float | None,
    claim_saved_approval: bool,
    claimed_saved_allow_hash: str | None,
    claimed_approval_request_id: str | None,
    saved: bool,
    custom: bool,
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
    settle: Callable[..., str | None],
) -> PauseSelection:
    reuse_identity: _ReuseIdentity = {
        "harness": harness,
        "tool_name": facts["tool_name"],
        "artifact_id": facts["artifact_id"],
        "launch_target": facts["launch_target"],
        "workspace": workspace,
        "identity": identity,
    }
    remaining = None if deadline is None else deadline - time.monotonic()
    expired = remaining is not None and remaining <= 0
    route = _SELECTION[claim_saved_approval, claimed_saved_allow_hash is not None, expired]
    peek = route["peek"]
    spend = route["spend"]
    # Read the wall clock before refreshing the monotonic budget so a pause
    # between clock samples cannot extend the deadline the store enforces.
    spend_before_ms = (
        None if deadline is None or not spend else int((time.time() + (deadline - time.monotonic())) * 1000)
    )
    continuation = {
        "saved_decision": saved,
        "custom_response": custom,
        "containment_receipt_only": facts["receipt_only"],
        "package_response": facts["package_review_reason"] is not None,
    }
    preview: PausePreview | PauseSelection | None
    # Check earlier peers against the packaged Rust continuation before
    # spending a grant. No extra RPC is available on an expired retry.
    actions = pause_actions(continuation)

    def check_action(action: str, reuse: str | None, fallback: str | None = None) -> None:
        if action != actions[int(reuse is not None)] or (fallback is not None and fallback != actions[0]):
            raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")

    if claimed_saved_allow_hash is not None:
        preview = native_hook_review_claimed_selection(
            store,
            **reuse_identity,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            inputs=continuation,
            claim_saved_approval=claim_saved_approval,
            spend_before_ms=spend_before_ms,
        )
    else:
        preview = native_hook_review_pause_preview(
            store,
            **reuse_identity,
            inputs=continuation,
            terminal=(
                terminal_review_selection(verdict, payload, relay_launch, spend_before_ms)
                if route["preview"] == "terminal"
                else None
            ),
            deadline=deadline,
            select_without_spend=route["preview"] == "inspect",
            inspection_verdict=verdict if route["preview"] == "inspect" else None,
            select_expired_retry=route["preview"] == "expired",
        )
    if isinstance(preview, PauseSelection):
        if preview.disposition == "expired":
            raise TimeoutError("Native approval review deadline expired")
        check_action(preview.disposition, preview.reuse)
        if route["preview"] == "inspect" or (preview.reuse or preview.disposition) not in route["late"]:
            require_review_time(deadline)
        return preview
    if preview is None:
        reuse_hint = settle(
            store,
            **reuse_identity,
            spend=False,
            peek=True,
            spend_before_ms=None,
        )
        plan = None
    else:
        reuse_hint, plan = preview.reuse, preview.plan
    if reuse_hint is not None and reuse_hint not in PAUSE_DELIVERY["replies"]["terminal"]["reuse"]:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    action = actions[int(reuse_hint is not None)]
    if plan is not None:
        check_action(plan.action, reuse_hint, plan.without_reuse)
    step = projected_route(
        _HANDOFF["reuse"][route["preview"]],
        {"action": action, "hint": reuse_hint},
        {
            "$inspected": preview is not None and preview.selected_without_spend,
            "$terminal": preview is not None and preview.terminal_reuse,
        },
    )
    if step == "retry" and harness:
        return PauseSelection(action, reuse_hint, kept_for_retry(harness))
    if step == "late_selection":
        return PauseSelection(action)

    require_review_time(deadline)
    if step == "selection":
        return PauseSelection(action)
    if step == "deliver":
        return PauseSelection(action, reuse_hint)
    if step == "complete":
        completion = complete_native_hook_review_reuse(
            store,
            **reuse_identity,
            spend_before_ms=spend_before_ms,
            verdict=verdict,
            payload=payload,
            relay_launch=relay_launch,
        )
        if completion is not None:
            if completion.reuse is not None:
                return PauseSelection(action, completion.reuse, completion.response)
            require_review_time(deadline)
            return PauseSelection(actions[0])
        # Only a refusal before send returns None. Recheck time after encoding
        # the oversized request before attempting the smaller legacy call.
        require_review_time(deadline)
    elif step != "settle":
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    reuse = settle(
        store,
        **reuse_identity,
        spend=spend,
        require_confirmation=spend,
        peek=peek,
        spend_before_ms=spend_before_ms,
    )
    if reuse is not None:
        return PauseSelection(action, reuse)

    # A null settlement confirms another retry won the race. The packaged
    # Rust plan already supplied the no-grant action, even for scalar peers.
    require_review_time(deadline)
    return PauseSelection(actions[0])

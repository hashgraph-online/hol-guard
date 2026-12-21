"""Select the approval continuation and settle only the chosen reuse."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TypedDict

from ..native_hook_review_pause import (
    NativeHookReviewPauseError,
    PausePlan,
    PausePreview,
    PauseSelection,
    complete_native_hook_review_reuse,
    native_hook_review_claimed_selection,
    native_hook_review_pause_preview,
    terminal_review_selection,
)
from ..native_review_payload_facts import ReviewPayloadFacts
from .hook_fail_closed import PAUSE_DELIVERY

_PENDING_RETRY_PLAN_SECONDS = 0.20
_DELIVERY: dict[tuple[bool, ...], tuple[str, str]] = {
    tuple(flags): (absent, present) for flags, (absent, present) in PAUSE_DELIVERY["rows"]
}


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
    guard_home: Path,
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
    standalone_plan: Callable[..., PausePlan],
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
    peek = expired and claim_saved_approval and claimed_saved_allow_hash is None
    # Read the wall clock before refreshing the monotonic budget so a pause
    # between clock samples cannot extend the deadline the store enforces.
    spend_before_ms = (
        None
        if deadline is None or peek or not claim_saved_approval
        else int((time.time() + (deadline - time.monotonic())) * 1000)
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
    actions = _DELIVERY[tuple(continuation[field] for field in PAUSE_DELIVERY["fields"])]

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
                if not expired and claim_saved_approval
                else None
            ),
            deadline=deadline,
            select_without_spend=not claim_saved_approval and not expired,
            select_expired_retry=expired,
        )
    if isinstance(preview, PauseSelection):
        if preview.disposition == "expired":
            raise TimeoutError("Native approval review deadline expired")
        check_action(preview.disposition, preview.reuse)
        if expired and claimed_saved_allow_hash is None:
            return preview
        if preview.disposition != "reuse" or (claimed_saved_allow_hash is not None and preview.reuse != "pending"):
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
    plan_inputs: dict[str, object] = {
        "custom_blocked": False,
        "policy_binding_valid": True,
        "exact_command_blocked": False,
        **continuation,
        "reuse": reuse_hint,
        "retry_peek": peek and reuse_hint is not None,
    }
    if reuse_hint == "pending" and expired:
        # A scalar reply from an older store only confirms that the retry
        # exists. The planner is read-only and this path never settles again.
        if plan is None:
            plan = standalone_plan(
                {**plan_inputs, "pending_harness": harness},
                guard_home=guard_home,
                deadline=time.monotonic() + _PENDING_RETRY_PLAN_SECONDS,
                confirmed_pending=True,
            )
        check_action(plan.action, reuse_hint, plan.without_reuse)
        return PauseSelection(plan.action, "pending" if plan.action == "reuse" else None, plan.pending_response)

    if plan is None:
        plan = standalone_plan(plan_inputs, guard_home=guard_home, deadline=deadline)
    else:
        require_review_time(deadline)
    check_action(plan.action, reuse_hint, plan.without_reuse)
    if preview is not None and preview.selected_without_spend:
        return PauseSelection(plan.action, reuse_hint if plan.action == "reuse" else None)
    if plan.action != "reuse":
        return PauseSelection(plan.action)
    completion = None
    if preview is not None and preview.terminal_reuse and claim_saved_approval and not peek:
        completion = complete_native_hook_review_reuse(
            store,
            **reuse_identity,
            spend_before_ms=spend_before_ms,
            verdict=verdict,
            payload=payload,
            relay_launch=relay_launch,
        )
    if completion is None:
        reuse = settle(
            store,
            **reuse_identity,
            spend=claim_saved_approval and not peek,
            peek=peek,
            spend_before_ms=spend_before_ms,
        )
    else:
        reuse = completion.reuse
    if reuse is not None:
        return PauseSelection("reuse", reuse, completion.response if completion is not None else None)

    # Another retry may have consumed the approval after the peek.
    require_review_time(deadline)
    if plan.without_reuse is not None:
        return PauseSelection(plan.without_reuse)
    fallback = standalone_plan(
        {**plan_inputs, "reuse": None, "retry_peek": False}, guard_home=guard_home, deadline=deadline
    )
    check_action(fallback.action, None)
    return PauseSelection(fallback.action)

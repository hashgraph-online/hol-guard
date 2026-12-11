"""Select the approval continuation and settle only the chosen reuse."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict

from ..native_hook_review_pause import PausePlan, native_hook_review_pause_preview
from ..native_review_payload_facts import ReviewPayloadFacts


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
    settle: Callable[..., str | None],
    standalone_plan: Callable[..., PausePlan],
) -> tuple[str, str | None]:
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
    # New peers rank their read-only lookup in the same store call. Older
    # peers return the same peek and still need the standalone planner.
    preview = (
        native_hook_review_pause_preview(store, **reuse_identity, inputs=continuation)
        if claimed_saved_allow_hash is None and not expired
        else None
    )
    if preview is None:
        reuse_hint = settle(
            store,
            **reuse_identity,
            spend=False,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            peek=True,
            spend_before_ms=None,
        )
        plan = None
    else:
        reuse_hint, plan = preview
    if reuse_hint == "pending" and expired:
        if saved:
            return "saved_decision", None
        if custom:
            return "custom_response", None
        return "reuse", "pending"

    plan_inputs: dict[str, object] = {
        "custom_blocked": False,
        "policy_binding_valid": True,
        "exact_command_blocked": False,
        **continuation,
        "reuse": reuse_hint,
        "retry_peek": peek and reuse_hint is not None,
    }
    if plan is None:
        plan = standalone_plan(plan_inputs, guard_home=guard_home, deadline=deadline)
    else:
        require_review_time(deadline)
    if plan.action != "reuse":
        return plan.action, None
    reuse = settle(
        store,
        **reuse_identity,
        spend=claim_saved_approval and not peek,
        claimed_saved_allow_hash=claimed_saved_allow_hash,
        claimed_approval_request_id=claimed_approval_request_id,
        peek=peek,
        spend_before_ms=spend_before_ms,
    )
    if reuse is not None:
        return "reuse", reuse

    # Another retry may have consumed the approval after the peek.
    require_review_time(deadline)
    if plan.without_reuse is not None:
        return plan.without_reuse, None
    fallback = standalone_plan(
        {**plan_inputs, "reuse": None, "retry_peek": False}, guard_home=guard_home, deadline=deadline
    )
    return fallback.action, None

"""Select the approval continuation and settle only the chosen reuse."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ..native_hook_review_pause import (
    PauseSelection,
    _exchange_pause,
    terminal_review_selection,
)
from ..native_stdio import NestedExchange


def native_hook_review_pause_preview(effect: Callable[..., object], **request: object) -> dict[str, object]:
    """Distinguish an empty store result from a missing preview channel."""
    reply = effect(**request)
    return {"ok": True, "value": dict(reply) if isinstance(reply, Mapping) else reply}


def require_review_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Native approval review deadline expired")


def select_review_pause(
    store: object,
    *,
    harness: str,
    review_evidence: Mapping[str, object] | None,
    workspace: Path | None,
    deadline: float | None,
    claim_saved_approval: bool,
    claimed_saved_allow_hash: str | None,
    claimed_approval_request_id: str | None,
    saved: bool,
    custom: bool,
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
    settle: Callable[..., str | None] | None = None,
    nested: NestedExchange | None = None,
    package: Callable[[], bool] | None = None,
    delivery: Callable[[dict[str, Any]], dict[str, object]] | None = None,
) -> PauseSelection:
    expired = deadline is not None and time.monotonic() >= deadline
    spend_before_ms = (
        None
        if deadline is None or not claim_saved_approval or (expired and claimed_saved_allow_hash is None)
        else int((time.time() + (deadline - time.monotonic())) * 1000)
    )

    result = _exchange_pause(
        store,
        harness=harness,
        workspace=workspace,
        inputs={"evidence": review_evidence, "saved_decision": saved, "custom_response": custom},
        deadline=deadline,
        expired=expired,
        claim_saved_approval=claim_saved_approval,
        claimed_saved_allow_hash=claimed_saved_allow_hash,
        claimed_approval_request_id=claimed_approval_request_id,
        spend_before_ms=spend_before_ms,
        terminal=terminal_review_selection(verdict, payload, relay_launch, spend_before_ms),
        inspection_verdict=verdict,
        nested=nested,
        finish=package is not None,
        delivery=delivery,
        package=package,
        check_deadline=lambda: require_review_time(deadline),
        preview=native_hook_review_pause_preview,
        scalar=settle,
    )
    if result.get("expired"):
        raise TimeoutError("Native approval review deadline expired")
    if delivery is None and not result["late"]:
        require_review_time(deadline)
    return PauseSelection(result["disposition"], result["reuse"], result["response"], result.get("operation"))

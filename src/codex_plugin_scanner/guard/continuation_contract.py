"""Continuation wire types and transport for a Rust-admitted store claim."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import InitVar, dataclass
from datetime import datetime
from importlib.resources import files
from typing import TYPE_CHECKING, Any, Literal

from .native_continuation_authority import (
    application_projection,
    offer_wire,
    result_dto,
)

if TYPE_CHECKING:
    from .codex_resume import StoreContinuationPlan


class _Cancellation(threading.Event):
    def __init__(self, cancelled: Callable[[], bool]) -> None:
        super().__init__()
        self._cancelled = cancelled

    def is_set(self) -> bool:
        if not super().is_set() and self._cancelled():
            self.set()
        return super().is_set()


ContinuationCapability = Literal["suspended-response", "session-resume", "retry-only", "unsupported"]
ContinuationStatus = Literal[
    "resumed",
    "already_resumed",
    "manual_retry_required",
    "blocked_not_resumed",
    "unsupported",
    "failed",
    "waiting",
]
ContinuationAction = Literal["allow_once", "block"]
CAPABILITY_CONTRACT_VERSION = "guard.harness-continuation.v2"


_ADMITTED_OFFER = object()


@dataclass(frozen=True, slots=True)
class ContinuationOffer:
    """Runtime-reported capability; it never derives continuation from display copy."""

    correlation_id: str
    harness: str
    capability: ContinuationCapability
    original_hook_attached: bool
    wait_deadline: datetime | None = None
    opaque_target_id: str | None = None
    contract_version: str = CAPABILITY_CONTRACT_VERSION

    _admission: InitVar[object] = None

    def __post_init__(self, _admission: object) -> None:
        if _admission is _ADMITTED_OFFER:
            return
        if application_projection("validate_offer", offer=offer_wire(self)).get("valid") is not True:
            raise ValueError("continuation offer validation unavailable")


@dataclass(frozen=True, slots=True)
class ContinuationResult:
    correlation_id: str
    capability: ContinuationCapability
    status: ContinuationStatus
    reason: str
    completed_at: datetime
    evidence_id: str


def execute_admitted(
    offer: ContinuationOffer,
    *,
    store_plan: StoreContinuationPlan,
    action: ContinuationAction,
    timeout_seconds: float,
    cancelled: Callable[[], bool],
    dispatch: dict[str, Any] | None,
) -> ContinuationResult:
    """Execute only the bound plan. The store owns replay and publication."""
    if timeout_seconds <= 0:
        raise ValueError("continuation timeout must be positive")
    plan = dispatch
    if plan is None:
        # Older residents returned the lease without its dispatch projection.
        plan = application_projection(
            "dispatch",
            offer=offer_wire(offer),
            action=action,
            now=store_plan.observed_at,
            attached_hook_waits=True,
        )
    interrupted = (plan["check_cancel"] and cancelled()) or (plan["recheck_cancel"] and cancelled())
    result = result_dto(plan["cancelled" if interrupted else "result"])
    adapter = result is None
    if result is None:
        result = _run_worker(store_plan, offer, action, timeout_seconds, cancelled, plan)
    if (result.correlation_id, result.capability) != (plan["correlation_id"], plan["capability"]):
        raise ValueError("continuation adapter returned mismatched evidence")
    effects = plan["effects"].get(result.status)
    if effects is None or (adapter and not effects["adapter"]):
        raise ValueError("continuation adapter returned a non-terminal status")
    return result


def _run_worker(
    store_plan: StoreContinuationPlan,
    offer: ContinuationOffer,
    action: ContinuationAction,
    timeout_seconds: float,
    cancelled: Callable[[], bool],
    plan: dict[str, Any],
) -> ContinuationResult:
    from .codex_resume import run_store_continuation_plan
    from .native_process_stop_scope import native_process_stop_scope

    outcomes = plan.get("worker_outcomes")
    if outcomes is None:
        # Read the frozen native v1 projection before any possible send.
        data = files("codex_plugin_scanner.guard.contracts").joinpath("continuation-worker-outcomes.v1.json")
        outcomes = json.loads(data.read_text(encoding="utf-8"))
    deadline = time.monotonic() + timeout_seconds
    stop = _Cancellation(cancelled)
    try:
        with native_process_stop_scope(stop):
            answer = run_store_continuation_plan(
                store_plan,
                offer,
                action,
                timeout_seconds,
                stop_event=stop,
                deadline=deadline,
                preserve_claim=True,
            )
    except (OSError, RuntimeError, TypeError, ValueError):
        answer = None
    row = outcomes.get(answer.status if answer is not None else "no_reply")
    if row is not None:
        event = row[(int(stop.is_set()) << 1) | int(time.monotonic() >= deadline)]
        if event is not None:
            answer = result_dto(plan[event])
    if answer is None:
        raise ValueError("missing continuation worker evidence")
    return answer

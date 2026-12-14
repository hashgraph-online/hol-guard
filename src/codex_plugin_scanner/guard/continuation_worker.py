"""Spawn-safe execution plan for harness continuation adapters."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .codex_resume import resume_worker
from .continuation_contract import ContinuationAction, ContinuationOffer, ContinuationResult
from .native_context import ensure_resident_prerequisite
from .native_continuation_authority import application_projection, offer_wire, result_dto
from .store import GuardStore


@dataclass(frozen=True, slots=True)
class StoreContinuationPlan:
    guard_home: str
    request_id: str
    observed_at: str


def run_store_continuation_plan(
    plan: StoreContinuationPlan,
    offer: ContinuationOffer,
    action: ContinuationAction,
    timeout_seconds: float,
) -> ContinuationResult:
    """Reconstruct the minimum store facade inside an isolated spawned process."""

    home = Path(plan.guard_home)
    if not ensure_resident_prerequisite(home, provision=False):
        raise RuntimeError("continuation_worker_unavailable")
    wire = offer_wire(offer)
    dispatch = application_projection(
        "prepare_worker", guard_home=home, offer=wire, action=action, now=plan.observed_at
    )
    fallback = result_dto(dispatch["fallback"])
    if fallback is None:
        raise RuntimeError("continuation_worker_unavailable")
    if dispatch["retry"] is not True:
        return fallback
    child_store = GuardStore(home, prime_policy_integrity=False, daemon_managed_schema=True)
    reply = resume_worker(
        child_store,
        request_id=plan.request_id,
        now=plan.observed_at,
        timeout_seconds=timeout_seconds,
        offer=wire,
        action=action,
    )
    return result_dto(reply) or fallback

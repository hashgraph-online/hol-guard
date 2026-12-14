"""Spawn-safe execution plan for harness continuation adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import cast
from uuid import uuid4

from .codex_resume import retry_worker_result
from .continuation_contract import ContinuationAction, ContinuationOffer, ContinuationResult, ContinuationStatus
from .native_context import ensure_resident_prerequisite
from .native_continuation_authority import application_projection, offer_wire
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
    dispatch = application_projection("worker", guard_home=home, offer=offer_wire(offer), action=action)
    if dispatch.get("retry") is not True:
        status, reason = "manual_retry_required", "manual_retry_required"
    else:
        child_store = GuardStore(home, prime_policy_integrity=False, daemon_managed_schema=True)
        status, reason = retry_worker_result(
            child_store, request_id=plan.request_id, now=plan.observed_at, timeout_seconds=timeout_seconds
        )
    return ContinuationResult(
        correlation_id=offer.correlation_id,
        capability=offer.capability,
        status=cast(ContinuationStatus, status),
        reason=reason,
        completed_at=datetime.fromisoformat(plan.observed_at),
        evidence_id=f"evidence-{uuid4().hex}",
    )

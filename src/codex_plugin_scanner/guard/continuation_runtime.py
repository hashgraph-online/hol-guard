"""Store-backed execution of the transport-free continuation contract."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from typing import Final, NamedTuple, cast

from .codex_app_server_target import codex_app_server_target_reachable
from .continuation_contract import (
    ContinuationAction,
    ContinuationCoordinator,
    ContinuationOffer,
    ContinuationResult,
)
from .continuation_payload import (
    continuation_payload as _payload,
)
from .continuation_payload import (
    continuation_result as _result,
)
from .continuation_payload import (
    mapping_value as _mapping,
)
from .continuation_payload import (
    parse_aware_timestamp as _parse_aware_timestamp,
)
from .continuation_payload import (
    previous_result as _previous_result,
)
from .continuation_payload import (
    text_value as _text,
)
from .continuation_worker import (
    StoreContinuationPlan,
    run_store_continuation_plan,
    settle_without_harness,
)
from .desktop_notifications import DesktopApprovalNotification, notify_pending_approval_once
from .native_continuation_authority import (
    native_live_hook_target,
    offer_dto,
    offer_wire,
    result_dto,
    result_wire,
)
from .native_runner_authority import native_runner_authority
from .setup_contracts import contract_for
from .store import GuardStore
from .store_continuation import continuation_store_call

_SESSION_KEYS = (
    "codex_thread_id",
    "thread_id",
    "threadId",
    "conversation_id",
    "conversationId",
    "session_id",
    "sessionId",
)
_CLAIM_LEASE_SECONDS: Final = 30.0
_run_store_continuation_plan = run_store_continuation_plan
_settle_without_harness = settle_without_harness


def continue_request_after_application(
    store: GuardStore,
    *,
    request_row: Mapping[str, object],
    action: str,
    now: str,
    timeout_seconds: float = 5.0,
    cancelled: Callable[[], bool] = lambda: False,
    headless: bool = True,
) -> dict[str, object]:
    """Continue one locally applied request without taking over Cloud delivery."""

    request_id = _required_text(request_row.get("request_id"), "continuation_request_id_missing")
    normalized_action = _continuation_action(action)
    observed_at = _parse_aware_timestamp(now)
    offer = _offer_from_request(
        store,
        request_row=request_row,
        request_id=request_id,
        observed_at=observed_at,
        headless=headless,
    )
    existing = store.get_request_resume(request_id)
    offer, offer_hash, previous = _continuation_replay_plan(
        request_row, existing, offer=offer, action=normalized_action
    )
    if previous is not None:
        _persist_attempt(
            store,
            request_id=request_id,
            action=normalized_action,
            offer=offer,
            result=previous,
            now=now,
        )
        return _payload(offer, previous, replayed=True)
    claim_id = store.claim_continuation_attempt(
        request_id=request_id,
        offer_hash=offer_hash,
        action=normalized_action,
        now=now,
        lease_seconds=max(_CLAIM_LEASE_SECONDS, timeout_seconds + 5.0),
    )
    if claim_id is None:
        wait_deadline = time.monotonic() + min(timeout_seconds, 0.5)
        while True:
            existing = store.get_request_resume(request_id)
            previous = _replayable_result(existing, offer=offer, offer_hash=offer_hash, action=normalized_action)
            if previous is not None:
                _persist_attempt(
                    store,
                    request_id=request_id,
                    action=normalized_action,
                    offer=offer,
                    result=previous,
                    now=now,
                )
                return _payload(offer, previous, replayed=True)
            if time.monotonic() >= wait_deadline:
                break
            time.sleep(0.01)
        return _payload(offer, _result(offer, "waiting", "continuation_claimed", now), replayed=True)
    coordinator = ContinuationCoordinator(
        record_attempt=lambda offer, action, result: _persist_attempt(
            store,
            request_id=request_id,
            action=action,
            offer=offer,
            result=result,
            now=now,
            claim_id=claim_id,
        ),
        notify_manual_retry=lambda offer, result: _notify_manual_retry(
            store,
            request_id=request_id,
            offer=offer,
            result=result,
            now=now,
        ),
        now=lambda: observed_at,
        isolated_plan=StoreContinuationPlan(
            guard_home=str(store.guard_home),
            request_id=request_id,
            observed_at=now,
        ),
        isolated_runner=_run_store_continuation_plan,
        settle_inline=lambda offer, _action, offer_cancelled: _settle_without_harness(
            offer, cancelled=offer_cancelled, observed_at=now
        ),
    )
    result = coordinator.continue_after_application(
        offer,
        action=normalized_action,
        timeout_seconds=timeout_seconds,
        cancelled=cancelled,
    )
    authoritative = _previous_result(store.get_request_resume(request_id), offer=offer, action=normalized_action)
    if authoritative is not None:
        return _payload(offer, authoritative, replayed=authoritative.evidence_id != result.evidence_id)
    return _payload(offer, result, replayed=False)


def _offer_from_request(
    store: GuardStore,
    *,
    request_row: Mapping[str, object],
    request_id: str,
    observed_at: datetime,
    headless: bool,
    operation_override: Mapping[str, object] | None = None,
) -> ContinuationOffer:
    operation = operation_override or store.get_guard_operation_for_approval_request(request_id)
    facts = continuation_offer_facts(
        store, harness=request_row.get("harness"), operation=operation, observed_at=observed_at
    )
    request = _correlation_fields(request_row)
    for field in ("continuation_snapshot", "continuation_snapshot_json", "decision_v2_json", "action_envelope_json"):
        request[field] = _correlation_fields(_mapping(request_row.get(field)))
    answer = native_runner_authority(
        "continuation_request_offer",
        {
            "request_id": request_id,
            "request": request,
            "operation_metadata": _correlation_fields(facts.metadata),
            "facts": {
                "harness": facts.harness,
                "original_hook_attached": facts.original_hook_attached,
                "wait_deadline": facts.wait_deadline.isoformat() if facts.wait_deadline is not None else None,
                "opaque_target_id": facts.opaque_target_id,
                "session_target_verified": facts.session_target_verified,
                "headless": headless,
                "now": observed_at.isoformat(),
            },
        },
    )
    return offer_dto(answer["offer"])


def _correlation_fields(value: Mapping[str, object]) -> dict[str, object]:
    """Bound the carrier to fields that could hold a gcr_ UUID."""
    return {
        key: candidate
        for key in ("correlationId", "correlation_id")
        if (candidate := _text(value.get(key))) is not None and len(candidate) == 40 and candidate.isascii()
    }


class ContinuationOfferFacts(NamedTuple):
    """What an offer reads from the harness and the operation that queued it."""

    harness: str
    metadata: Mapping[str, object]
    original_hook_attached: bool
    wait_deadline: datetime | None
    opaque_target_id: str | None
    session_target_verified: bool


def continuation_offer_facts(
    store: GuardStore,
    *,
    harness: object,
    operation: Mapping[str, object] | None,
    observed_at: datetime,
) -> ContinuationOfferFacts:
    canonical = _canonical_harness(harness)
    metadata: Mapping[str, object] = _mapping(operation.get("metadata")) if isinstance(operation, Mapping) else {}
    deadline, process_unavailable = native_live_hook_target(store.guard_home, operation=operation, metadata=metadata)
    original_hook_attached = canonical == "codex" and deadline is not None and deadline > observed_at
    raw_target = _first_text(metadata, _SESSION_KEYS)
    session_target_verified = (
        canonical == "codex"
        and not original_hook_attached
        and not process_unavailable
        and raw_target is not None
        and codex_app_server_target_reachable(metadata)
    )
    return ContinuationOfferFacts(
        canonical,
        metadata,
        original_hook_attached,
        deadline,
        _opaque_target_id(canonical, raw_target),
        session_target_verified,
    )


def continuation_offer_payload(
    store: GuardStore,
    *,
    request_row: Mapping[str, object],
    now: str,
    headless: bool,
    operation: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Serialize only capability facts that a Cloud reviewer may safely consume."""

    request_id = _required_text(request_row.get("request_id"), "continuation_request_id_missing")
    offer = _offer_from_request(
        store,
        request_row=request_row,
        request_id=request_id,
        observed_at=_parse_aware_timestamp(now),
        headless=headless,
        operation_override=operation,
    )
    return {
        "correlationId": offer.correlation_id,
        "capability": offer.capability,
        "hookAttached": offer.original_hook_attached,
        "opaqueTargetId": offer.opaque_target_id,
        "waitDeadline": offer.wait_deadline.isoformat() if offer.wait_deadline is not None else None,
    }


def _finalize_persist_attempt(
    store: GuardStore,
    *,
    request_id: str,
    action: ContinuationAction,
    offer: ContinuationOffer,
    result: ContinuationResult,
    now: str,
    claim_id: str | None = None,
    approval_decision: Mapping[str, object] | None = None,
) -> bool:
    finalized = continuation_store_call(
        store,
        "store_finalize_projected",
        request_id=request_id,
        action=action,
        offer=offer_wire(offer),
        result=result_wire(result),
        operation=store.get_guard_operation_for_approval_request(request_id),
        prior=store.get_request_resume(request_id),
        now=now,
        claim_id=claim_id,
        approval_decision=approval_decision,
    )
    return cast(bool, finalized["finalized"])


def _continuation_replay_plan(
    request_row: Mapping[str, object],
    existing: Mapping[str, object] | None,
    *,
    offer: ContinuationOffer,
    action: ContinuationAction,
) -> tuple[ContinuationOffer, str, ContinuationResult | None]:
    plan = native_runner_authority(
        "continuation_replay_plan",
        {
            "prior": existing,
            "offer": offer_wire(offer),
            "action": action,
            "snapshot": _snapshot_for_replay(request_row) if existing is not None else None,
        },
    )
    deadline = plan["frozen_deadline"]
    if deadline is not None:
        offer = replace(
            offer,
            capability="suspended-response",
            original_hook_attached=True,
            wait_deadline=datetime.fromisoformat(deadline),
            opaque_target_id=None,
        )
    return offer, plan["offer_hash"], result_dto(plan["result"])


def _snapshot_for_replay(request_row: Mapping[str, object]) -> dict[str, object] | None:
    """Decode stored snapshot JSON and keep the deadline's original offset."""
    raw_snapshot = request_row.get("continuation_snapshot")
    if raw_snapshot is None:
        raw_snapshot = request_row.get("continuation_snapshot_json")
    if isinstance(raw_snapshot, str):
        try:
            raw_snapshot = json.loads(raw_snapshot)
        except ValueError:
            return None
    if not isinstance(raw_snapshot, Mapping) or any(
        not isinstance(key, str) or (value is not None and not isinstance(value, (str, bool)))
        for key, value in raw_snapshot.items()
    ):
        return None
    deadline = raw_snapshot.get("waitDeadline")
    if not isinstance(deadline, str):
        return None
    try:
        wait_deadline = datetime.fromisoformat(deadline)
    except ValueError:
        return None
    if wait_deadline.utcoffset() is None:
        return None
    return {**raw_snapshot, "waitDeadline": wait_deadline.isoformat()}


def _replayable_result(
    existing: Mapping[str, object] | None,
    *,
    offer: ContinuationOffer,
    offer_hash: str,
    action: ContinuationAction,
) -> ContinuationResult | None:
    """Ask the native replay only for a row bound to this offer and action.

    Replay can only succeed for a row carrying this offer hash, this action and
    a persisted status, so the claim-wait loop skips the native round trip for
    every other row.
    """
    if (
        not isinstance(existing, Mapping)
        or existing.get("continuation_offer_hash") != offer_hash
        or existing.get("continuation_action") != action
        or not isinstance(existing.get("continuation_status"), str)
    ):
        return None
    return _previous_result(existing, offer=offer, action=action)


def _persist_attempt(
    store: GuardStore,
    *,
    request_id: str,
    action: ContinuationAction,
    offer: ContinuationOffer,
    result: ContinuationResult,
    now: str,
    claim_id: str | None = None,
) -> None:
    _ = _finalize_persist_attempt(
        store,
        request_id=request_id,
        action=action,
        offer=offer,
        result=result,
        now=now,
        claim_id=claim_id,
    )


def _notify_manual_retry(
    store: GuardStore,
    *,
    request_id: str,
    offer: ContinuationOffer,
    result: ContinuationResult,
    now: str,
) -> None:
    _ = result, now
    request = store.get_approval_request(request_id)
    if not isinstance(request, Mapping):
        return
    approval_url = _text(request.get("approval_url")) or ""
    _ = notify_pending_approval_once(
        DesktopApprovalNotification(
            request_id=f"continuation-{request_id}",
            title="HOL Guard requires a manual retry",
            message=f"{offer.harness.title()} cannot continue this approved action automatically. Retry it locally.",
            approval_url=approval_url,
        )
    )


def _continuation_action(value: str) -> ContinuationAction:
    if value in {"allow", "allow_once"}:
        return "allow_once"
    if value == "block":
        return "block"
    raise ValueError("continuation_action_invalid")


def _canonical_harness(value: object) -> str:
    text = _text(value)
    if text is None:
        return "unknown"
    contract = contract_for(text)
    return contract.harness if contract is not None else text.lower()


def _opaque_target_id(harness: str, raw_target: str | None) -> str | None:
    if raw_target is None:
        return None
    return f"target-{sha256(f'{harness}:{raw_target}'.encode()).hexdigest()[:32]}"


def _required_text(value: object, error: str) -> str:
    result = _text(value)
    if result is None:
        raise ValueError(error)
    return result


def _first_text(mapping: Mapping[str, object], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = _text(mapping.get(key))
        if value is not None:
            return value
    return None

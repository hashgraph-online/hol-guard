"""Store-backed execution of the transport-free continuation contract."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import NamedTuple, cast

from .codex_app_server_target import codex_app_server_target_reachable, offer_session_json
from .codex_resume import ContinuationPendingError, StoreContinuationPlan
from .continuation_contract import (
    ContinuationAction,
    ContinuationCoordinator,
    ContinuationOffer,
    ContinuationResult,
)
from .continuation_snapshot import correlation_fields, correlation_request
from .desktop_notifications import DesktopApprovalNotification, notify_pending_approval_once
from .native_continuation_authority import (
    application_projection,
    live_hook_target_args,
    offer_dto,
    offer_wire,
    parse_aware_timestamp,
    result_dto,
    result_wire,
    wait_for_claim_result,
)
from .native_continuation_authority import (
    continuation_payload as _payload,
)
from .native_runner_authority import (
    NativeRunnerAuthorityRefusalError,
    native_runner_authority,
)
from .store import GuardStore
from .store_continuation import continuation_store_call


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

    identity = application_projection(
        "apply", guard_home=store.guard_home, request_id=_wire_id(request_row), action=action
    )
    request_id = identity["request_id"]
    normalized_action = identity["action"]
    observed_at = parse_aware_timestamp(now)
    offer_args = _request_offer_args(
        store,
        request_row=request_row,
        request_id=request_id,
        observed_at=observed_at,
        headless=headless,
    )
    admission = continuation_store_call(
        store,
        "store_begin",
        **offer_args,
        action=normalized_action,
        now=now,
        timeout_seconds=timeout_seconds,
        snapshot_source=_snapshot_source(request_row),
    )
    offer = offer_dto(admission["offer"], admitted=True)
    previous = result_dto(admission["result"])
    claim_id = admission["claim_id"]

    def pending() -> dict[str, object]:
        return native_runner_authority(
            "continuation_pending_claim",
            {"offer": offer_wire(offer), "now": observed_at.isoformat(), "action": normalized_action},
        )

    if previous is None and claim_id is None:
        deadline = time.monotonic() + admission["wait_seconds"]
        answered, previous = wait_for_claim_result(
            store.guard_home,
            store.path,
            request_id,
            offer,
            normalized_action,
            deadline=deadline,
        )
        if not answered:
            # Give the owner its full native budget before the final bound read.
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            _, _, previous = _stored_continuation_replay(store, request_id, offer=offer, action=normalized_action)
        if previous is None:
            return pending()
    if previous is not None:
        return _persist_attempt(
            store, request_id=request_id, action=normalized_action, offer=offer, result=previous, now=now
        )
    if not isinstance(claim_id, str) or not claim_id:
        raise ValueError("continuation claim unavailable")
    dispatch = admission.get("dispatch")
    # Earlier residents did not bundle the pending projection. Prepare it
    # before handing off a worker so losing the reply needs no further I/O.
    pending_response = dispatch.get("pending") if dispatch is not None else None
    if pending_response is None and (dispatch is None or dispatch.get("result") is None):
        pending_response = pending()
    notice = admission["notice"]
    coordinator = ContinuationCoordinator[object](
        now=lambda: observed_at,
        store_plan=StoreContinuationPlan(
            guard_home=str(store.guard_home),
            request_id=request_id,
            observed_at=now,
            worker=dispatch.get("worker") if dispatch is not None else None,
        ),
        attached_hook_waits=True,
    )
    try:
        result = coordinator.execute_admitted(
            offer,
            action=normalized_action,
            timeout_seconds=timeout_seconds,
            cancelled=cancelled,
            dispatch=dispatch,
        )
    except ContinuationPendingError:
        # Do not publish terminal evidence for a send whose answer was lost.
        if not isinstance(pending_response, dict):
            raise ValueError("missing pending continuation projection") from None
        return pending_response
    return _persist_attempt(
        store,
        request_id=request_id,
        action=normalized_action,
        offer=offer,
        result=result,
        now=now,
        claim_id=claim_id,
        notice=notice,
    )


def _request_offer_args(
    store: GuardStore,
    *,
    request_row: Mapping[str, object],
    request_id: str,
    observed_at: datetime,
    headless: bool,
    operation_override: Mapping[str, object] | None = None,
) -> dict[str, object]:
    operation = operation_override or store.get_guard_operation_for_approval_request(request_id)
    facts = continuation_offer_facts(
        store, harness=request_row.get("harness"), operation=operation, observed_at=observed_at
    )
    return {
        "request_id": request_id,
        "request": correlation_request(request_row),
        "operation_metadata": correlation_fields(facts.metadata),
        "facts": {
            "harness": facts.harness,
            "original_hook_attached": facts.original_hook_attached,
            "wait_deadline": facts.wait_deadline.isoformat() if facts.wait_deadline is not None else None,
            "opaque_target_id": facts.opaque_target_id,
            "session_target_verified": facts.session_target_verified,
            "headless": headless,
            "now": observed_at.isoformat(),
        },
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
    metadata: Mapping[str, object] = _mapping(operation.get("metadata")) if isinstance(operation, Mapping) else {}
    facts = native_runner_authority(
        "continuation_offer_target",
        {
            "harness": harness if isinstance(harness, str) else None,
            "observed_at": observed_at.isoformat(),
            "live": live_hook_target_args(operation, metadata),
            "session_json": offer_session_json(metadata),
        },
        guard_home=store.guard_home,
    )
    # Older residents and busy probe pools request isolated proof.
    verified = facts.get("session_target_verified")
    if "session_target_verified" not in facts and facts.get("probe_session") is True:
        verified = codex_app_server_target_reachable(metadata)
    deadline = facts["wait_deadline"]
    return ContinuationOfferFacts(
        facts["harness"],
        metadata,
        facts["original_hook_attached"],
        datetime.fromisoformat(deadline) if deadline is not None else None,
        facts["opaque_target_id"],
        verified is True,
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

    request_id = application_projection("offer", guard_home=store.guard_home, request_id=_wire_id(request_row))[
        "request_id"
    ]
    offer_args = _request_offer_args(
        store,
        request_row=request_row,
        request_id=request_id,
        observed_at=parse_aware_timestamp(now),
        headless=headless,
        operation_override=operation,
    )
    return native_runner_authority("continuation_public_offer", offer_args)


def _persist_attempt(
    store: GuardStore,
    *,
    request_id: str,
    action: ContinuationAction,
    offer: ContinuationOffer,
    result: ContinuationResult,
    now: str,
    claim_id: str | None = None,
    notice: Mapping[str, str] | None = None,
) -> dict[str, object]:
    fields = dict(
        request_id=request_id,
        action=action,
        offer=offer_wire(offer),
        result=result_wire(result),
        now=now,
        claim_id=claim_id,
        approval_decision=None,
    )
    try:
        cwd = str(Path.cwd())
    except OSError:
        cwd = None
    try:
        finalized = continuation_store_call(store, "store_finalize_current", cwd=cwd, publish=True, **fields)
    except NativeRunnerAuthorityRefusalError as error:
        # The older resident proved it did not recognize this write. Any
        # transport or finalization failure leaves delivery uncertain.
        if str(error) != "native_runner_authority_unknown_kind":
            raise
        finalized = continuation_store_call(
            store,
            "store_finalize_projected",
            operation=store.get_guard_operation_for_approval_request(request_id),
            prior=store.get_request_resume(request_id),
            **fields,
        )
    if "publication" in finalized:
        publication = cast(dict[str, object], finalized["publication"])
        if notice is not None and publication.get("localManualRetryNotification") is True:
            _notify_manual_retry(store, request_id, notice)
        return publication
    # Earlier writers acknowledged the transaction without projecting its winner.
    # A waiting write may already have been superseded by the attached hook.
    if finalized["finalized"] is True and result.status != "waiting":
        # Deliver the acknowledged owner's prompt even if projection later fails.
        if claim_id is not None and notice is not None and result.status == "manual_retry_required":
            _notify_manual_retry(store, request_id, notice)
        return _payload(offer, result, replayed=claim_id is None)
    _, _, authoritative = _stored_continuation_replay(store, request_id, offer=offer, action=action)
    if authoritative is None:
        if finalized["finalized"] is True:
            return _payload(offer, result, replayed=claim_id is None)
        raise RuntimeError("continuation publication missing bound evidence")
    return _payload(offer, authoritative, replayed=True)


def _snapshot_source(request_row: Mapping[str, object] | None) -> str | None:
    snapshot = None
    if request_row is not None:
        snapshot = request_row.get("continuation_snapshot")
        if snapshot is None:
            snapshot = request_row.get("continuation_snapshot_json")
        if isinstance(snapshot, Mapping):
            snapshot = dict(snapshot)
        try:
            snapshot = json.dumps(snapshot, ensure_ascii=True, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            snapshot = None
    return snapshot


def _stored_continuation_replay(
    store: GuardStore,
    request_id: str,
    *,
    offer: ContinuationOffer,
    action: ContinuationAction,
    request_row: Mapping[str, object] | None = None,
) -> tuple[ContinuationOffer, str, ContinuationResult | None]:
    replay = {
        "offer": offer_wire(offer),
        "action": action,
        "snapshot_source": _snapshot_source(request_row),
    }
    response = store.get_request_continuation_replay(request_id, replay)
    plan = response.get("replay_plan") if response is not None else None
    if not isinstance(plan, dict):
        # Older residents return the unprojected row from the same read.
        plan = native_runner_authority("continuation_replay_source_plan", {**replay, "prior": response})
    if plan["frozen_deadline"] is not None:
        selected = plan.get("frozen_offer")
        if selected is None:
            selected = native_runner_authority(
                "continuation_legacy_frozen_offer",
                {
                    "offer": replay["offer"],
                    "frozen_deadline": plan["frozen_deadline"],
                    "offer_hash": plan["offer_hash"],
                },
                guard_home=store.guard_home,
            )
        offer = offer_dto(selected)
    return offer, plan["offer_hash"], result_dto(plan["result"])


def _notify_manual_retry(store: GuardStore, request_id: str, notice: Mapping[str, str]) -> None:
    request = store.get_approval_request(request_id)
    if not isinstance(request, Mapping):
        return
    url = request.get("approval_url")
    _ = notify_pending_approval_once(
        DesktopApprovalNotification(approval_url=url.strip() if isinstance(url, str) else "", **notice)
    )


def _wire_id(row: Mapping[str, object]) -> str | None:
    request_id = row.get("request_id")
    return request_id if isinstance(request_id, str) else None


def _mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        return {}
    mapping = cast(Mapping[object, object], value)
    return {key: item for key, item in mapping.items() if isinstance(key, str)}

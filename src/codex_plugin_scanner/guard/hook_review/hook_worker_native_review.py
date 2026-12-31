"""Bounded native review across acknowledged control-authority transitions."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from typing_extensions import NotRequired, TypedDict, Unpack

from ..native_hook_render import native_posture_granted
from ..native_hook_review_binding import admit_accepted_call, native_review_settle_claimed_payload, relay_launch
from ..native_policy_fence_window import (
    POLICY_SOURCE_FENCE_ERROR,
    POLICY_UPDATE_PENDING_REASON,
    POLICY_UPDATE_PENDING_REASON_CODE,
    PolicySourceFenceBusyError,
    PolicySourceFenceWait,
    native_review_fence,
    native_review_retry_decision,
    published_binding_token,
)
from ..native_policy_snapshot_constants import NativePolicySnapshotError
from ..native_resident_client import (
    native_resident_client_failure_hold_key,
    record_native_resident_client_failure_code,
    record_native_resident_client_failure_hold_key,
)
from ..resident_evidence_edge import PostToolEvidenceAttempt, evidence_plan
from .hook_fail_closed import OFFLINE_AVAILABILITY, PAUSE_DELIVERY
from .hook_worker_native_evidence import (
    ReviewDelivery,
    StructuredOutage,
    final_pre_tool_handoff_supported,
    submit_edge_receipt,
)
from .hook_worker_readiness import observed_workspace_policy_binding

if TYPE_CHECKING:
    from .hook_worker_native import _HookWorkerNativeHost

# Rust projects these tables for the callback, including when a rejected
# request has no time left for a second trip to the resident.
_HANDOFF = PAUSE_DELIVERY["handoff"]
_BINDING = _HANDOFF["binding"]
_REVIEW = {tuple(flags): action for flags, action in _HANDOFF["review"]}
_REFRESH = OFFLINE_AVAILABILITY["review_refresh"]
SNAPSHOT_NOT_CURRENT_ERROR: str = _REFRESH["post_tool_error"]
NATIVE_REVIEW_REFRESH_ERRORS = frozenset(_REFRESH["modes"])
CONTROL_BINDING_REFRESH_ERRORS = NATIVE_REVIEW_REFRESH_ERRORS - {SNAPSHOT_NOT_CURRENT_ERROR}


class NativePolicyBindingRefreshError(RuntimeError):
    def __init__(self, code: str, generation: object = None, *, recording_only: bool = False) -> None:
        if code not in NATIVE_REVIEW_REFRESH_ERRORS:
            raise ValueError("unsupported native binding refresh")
        super().__init__(code)
        self.code = code
        self.generation = generation if isinstance(generation, int) and not isinstance(generation, bool) else None
        # Posture of the rejected ACKed binding, so a refresh that cannot
        # complete keeps a Watch binding recording instead of stopping.
        self.recording_only = recording_only is True


class ReviewInputs(TypedDict):
    payload: dict[str, object]
    harness: str
    event_name: str
    default_harness: str
    home_dir: Path
    guard_home: Path
    workspace: Path | None
    deadline: float | None
    claim_saved_approval: NotRequired[bool]
    claimed_saved_allow_hash: NotRequired[str | None]
    claimed_approval_request_id: NotRequired[str | None]
    policy_snapshot: NotRequired[Mapping[str, object] | None]
    workspace_policy_observed: NotRequired[bool]
    post_tool_evidence: NotRequired[PostToolEvidenceAttempt | None]


def _replacement(
    worker: _HookWorkerNativeHost,
    workspace: Path | None,
    deadline: float | None,
    failure: str,
    generation: object,
    decision: Mapping[str, object] | None,
) -> Mapping[str, object] | None:
    """Bind the planner's single refresh to the rejected generation and its permitted posture."""
    if deadline is None or not decision or decision.get("decision") != "refresh":
        return None
    echoed = decision.get("generation", generation)
    if type(generation) is int and (type(echoed) is not int or echoed != generation):
        return None
    mode = decision.get("replacement_mode")
    if not isinstance(mode, str) or mode != _REFRESH["modes"].get(failure):
        return None
    refresh = getattr(getattr(worker, "policy_snapshot_publisher", None), "request_control_binding_refresh", None)
    if not callable(refresh) or time.monotonic() >= deadline:
        return None
    refresh(generation if type(generation) is int else None, deadline=deadline)
    snapshot = worker._native_policy_snapshot(workspace, deadline=deadline)
    accepted = _REFRESH["accepted"].get(mode)
    if snapshot is None or accepted is None or accepted[int(snapshot.get("mode") == "enforce")] is not True:
        return None
    return snapshot if time.monotonic() < deadline else None


def superseded_post_tool_snapshot(
    worker: _HookWorkerNativeHost,
    policy_snapshot: Mapping[str, object],
    event_name: str,
    *,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
) -> Mapping[str, object] | None:
    """Return a fresh ACKed binding after another publisher superseded this one.

    A contained test run or other short-lived CLI hook publishes its own
    snapshot while the tool runs, so the PostToolUse that follows can find the
    worker's binding no longer current. Refresh once within the original
    deadline; any other failure, including a refresh that cannot complete,
    keeps the existing unavailable answer.
    """
    if deadline is None or time.monotonic() >= deadline or getattr(worker, "_publish_native_policy", False) is not True:
        return None
    publisher = getattr(worker, "policy_snapshot_publisher", None)
    request_refresh = getattr(publisher, "request_control_binding_refresh", None)
    if not callable(request_refresh):
        return None
    generation = policy_snapshot.get("generation")
    hold_key = native_resident_client_failure_hold_key()
    try:
        decision = native_review_retry_decision(
            guard_home=guard_home,
            request_id=uuid.uuid4().hex,
            failure_code=SNAPSHOT_NOT_CURRENT_ERROR,
            event_name=event_name,
            elapsed_ms=0,
            remaining_ms=max(0, int((deadline - time.monotonic()) * 1_000)),
            refreshed_once=False,
            publisher_enabled=True,
            snapshot_present=True,
            snapshot_enforcing=policy_snapshot.get("mode") == "enforce",
            generation=generation,
            deadline=deadline,
        )
        return _replacement(worker, workspace, deadline, SNAPSHOT_NOT_CURRENT_ERROR, generation, decision)
    except (OSError, TimeoutError, NativePolicySnapshotError):
        return None
    finally:
        record_native_resident_client_failure_code(SNAPSHOT_NOT_CURRENT_ERROR)
        record_native_resident_client_failure_hold_key(hold_key)


def review_native_edge(worker: _HookWorkerNativeHost, **request: Unpack[ReviewInputs]) -> dict[str, object]:
    """Forward rejected admissions to the native planner. Never retry an accepted decision."""
    from .hook_worker_native import _record_unavailable_native

    event, home, deadline = request["event_name"], request["guard_home"], request["deadline"]
    request["post_tool_evidence"] = (
        request.get("post_tool_evidence") or PostToolEvidenceAttempt()
        if evidence_plan(event)["edge"] == "post"
        else None
    )
    wait = PolicySourceFenceWait(deadline, guard_home=home)
    attempted = [request.get("policy_snapshot")]
    refreshed = False
    try:
        while True:
            request["deadline"] = wait.attempt_deadline
            try:
                return _review_native_edge_once(worker, **request, snapshot_holder=attempted)
            except (PolicySourceFenceBusyError, NativePolicyBindingRefreshError) as error:
                request["workspace_policy_observed"] = False
                fence = isinstance(error, PolicySourceFenceBusyError)
                if fence:
                    request["policy_snapshot"] = None
                    wait.start()
                code = POLICY_SOURCE_FENCE_ERROR if fence else error.code
                generation = None if fence else error.generation
                snapshot = attempted[0]
                started = time.monotonic()
                decision = native_review_retry_decision(
                    guard_home=home,
                    request_id=wait.request_id,
                    failure_code=code,
                    event_name=event,
                    elapsed_ms=wait.elapsed_ms,
                    remaining_ms=max(0, int((deadline - started) * 1000)) if deadline is not None else 0,
                    refreshed_once=not fence and refreshed,
                    publisher_enabled=not fence and getattr(worker, "_publish_native_policy", False) is True,
                    snapshot_present=snapshot is not None,
                    snapshot_enforcing=snapshot is not None and snapshot.get("mode") == "enforce",
                    generation=generation,
                    deadline=deadline,
                )
                if isinstance(error, PolicySourceFenceBusyError):
                    if decision is None and wait.pause():
                        continue
                    if (
                        decision
                        and decision.get("decision") == "wait"
                        and isinstance(poll := decision.get("poll"), Mapping)
                        and wait.pause(poll=poll, plan_started=started)
                    ):
                        continue
                    wait.abort()
                    response = _record_unavailable_native(
                        worker,
                        request["payload"],
                        harness=request["harness"],
                        event_name=event,
                        guard_home=home,
                        reason_code=POLICY_UPDATE_PENDING_REASON_CODE,
                        reason=POLICY_UPDATE_PENDING_REASON,
                    )
                else:
                    if not refreshed:
                        fresh = _replacement(worker, request["workspace"], deadline, code, generation, decision)
                        if fresh is not None:
                            request["policy_snapshot"] = fresh
                            refreshed = True
                            continue
                    response = _record_unavailable_native(
                        worker,
                        request["payload"],
                        harness=request["harness"],
                        event_name=event,
                        guard_home=home,
                        reason_code=_BINDING["refresh"],
                        deadline=deadline,
                        watch_reason=_REFRESH["watch_delivery"]
                        .get(code, {})
                        .get(event, (None, None))[int(error.recording_only)],
                    )
                response["native_failure_code"] = code
                return response
    finally:
        wait.finish()


def _review_native_edge_once(
    worker: _HookWorkerNativeHost,
    *,
    payload: dict[str, object],
    harness: str,
    event_name: str,
    default_harness: str,
    home_dir: Path,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
    claim_saved_approval: bool = True,
    claimed_saved_allow_hash: str | None = None,
    claimed_approval_request_id: str | None = None,
    policy_snapshot: Mapping[str, object] | None = None,
    snapshot_holder: list[Mapping[str, object] | None] | None = None,
    workspace_policy_observed: bool = False,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
) -> dict[str, object]:
    from .hook_worker_native import _record_unavailable_native

    # Only the publisher's acknowledged binding is used here. HTTP payload
    # fields never establish snapshot authority. Rust still checks the
    # resident generation, digest and all installed floors.
    if (
        policy_snapshot is None
        and workspace_policy_observed
        and getattr(worker, "_publish_native_policy", False) is True
    ):
        policy_snapshot = observed_workspace_policy_binding(worker.policy_snapshot_publisher, workspace)
    if policy_snapshot is None:
        policy_snapshot = worker._native_policy_snapshot(workspace, deadline=deadline)
    if snapshot_holder is not None:
        snapshot_holder[0] = policy_snapshot
    # Native evaluation and Python delivery use the same acknowledged
    # posture. A local Watch edit cannot weaken an enforcing snapshot
    # before its replacement is accepted. A missing binding takes the
    # unavailable route and cannot establish recording-only authority.
    recording_only = native_posture_granted(
        "recording", policy_snapshot, harness, guard_home=guard_home, deadline=deadline
    )

    def refuse(reason_code: str) -> dict[str, object]:
        return _record_unavailable_native(
            worker,
            payload,
            harness=harness,
            event_name=event_name,
            reason_code=reason_code,
            guard_home=guard_home,
            structured_outage=StructuredOutage(workspace, deadline),
        )

    fenced: bool | None = None
    unleased_binding: str | None = None
    delivery = ReviewDelivery(attempt=post_tool_evidence)
    try:
        with native_review_fence(
            policy_snapshot=policy_snapshot,
            event_name=event_name,
            recording_only=recording_only,
            guard_home=guard_home,
            deadline=deadline,
        ) as fenced:
            if fenced is None:
                unleased_binding = published_binding_token(worker.policy_snapshot_publisher, deadline=deadline)
            # A claimed saved approval is only peeked here. Spend it after the
            # final binding check below, so a superseded binding cannot consume
            # an approval whose allow we refuse to deliver.
            binding = _BINDING["routes"][int(fenced is None)][int(unleased_binding is not None)]
            handoff = _REVIEW[
                claim_saved_approval,
                claimed_saved_allow_hash is not None,
                binding["bound"],
            ]
            response, native_used = worker._review_native_edge_with_snapshot(
                payload=payload,
                harness=harness,
                event_name=event_name,
                default_harness=default_harness,
                home_dir=home_dir,
                guard_home=guard_home,
                workspace=workspace,
                deadline=deadline,
                policy_snapshot=policy_snapshot,
                recording_only=recording_only,
                claim_saved_approval=handoff["claim_in_review"],
                claimed_saved_allow_hash=claimed_saved_allow_hash,
                claimed_approval_request_id=claimed_approval_request_id,
                defer_accepted_recording=handoff["defer_recording"],
                delivery=delivery,
            )
            # A deadline that passed while this decision was being reached
            # says the host was busy, not that the answer is stale, and
            # discarding it turns ordinary work into an approval row. The
            # fence's own entry check still refuses to start a review that is
            # already out of time.
        # Sample locally just before settlement. Another resident round trip
        # would widen the interval between the last observation and the spend.
        equal = False
        if binding["compare"]:
            equal = published_binding_token(worker.policy_snapshot_publisher) == unleased_binding
        refusal = binding["refusal"][int(equal)]
        if refusal is not None:
            return refuse(refusal)
        if handoff["defer_recording"]:
            from .hook_worker_native import _record_native_pre_activity

            uncertain = delivery.attempt is not None and delivery.attempt.uncertain
            writers = evidence_plan(event_name)["claimed"][int(uncertain)]
            steps = writers[int(final_pre_tool_handoff_supported(worker))]
            if "receipt" in steps:
                submit_edge_receipt(worker, delivery.receipt, recorded=delivery.receipt_recorded)
            if handoff["spend_after_check"] and claimed_saved_allow_hash is not None:
                spent = native_review_settle_claimed_payload(
                    worker.store,
                    harness=harness,
                    payload=payload,
                    workspace=workspace,
                    identity=claimed_saved_allow_hash,
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
                    spend=True,
                    final_response=response,
                    spend_before_ms=None
                    if deadline is None
                    else int((time.time() + deadline - time.monotonic()) * 1000),
                )
                if isinstance(spent, dict):
                    return spent
                settlement = _HANDOFF["settlement"].get(spent) if isinstance(spent, str) else None
                if settlement == "kept_for_retry":
                    from .hook_fail_closed import kept_for_retry

                    return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
                if settlement != "deliver":
                    if "flush_on_failure" in steps:
                        submit_edge_receipt(worker, delivery.receipt, recorded=delivery.receipt_recorded)
                    return refuse(_BINDING["settlement"])
            if "activity" in steps:
                response = _record_native_pre_activity(
                    worker,
                    harness,
                    payload,
                    response,
                    delivery.receipt,
                    recorded=delivery.activity_recorded,
                    receipt_recorded=delivery.receipt_recorded or "receipt" in steps,
                )
        if native_used:
            worker.metrics.record_route("native_resident")
        if delivery.reviewed_harness is not None:
            return admit_accepted_call(
                worker.store,
                harness=delivery.reviewed_harness,
                claim_saved_approval=claim_saved_approval,
                payload=payload,
                response=response,
                relay_launch=relay_launch(workspace, home_dir, claim=claim_saved_approval),
            )
        return response
    except TimeoutError:
        return refuse(_BINDING["deadline"])
    except (OSError, NativePolicySnapshotError):
        if fenced is False:
            raise
        return refuse(_BINDING["fence"])

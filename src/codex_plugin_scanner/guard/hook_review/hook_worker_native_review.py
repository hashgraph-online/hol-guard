"""Bounded native review across acknowledged control-authority transitions."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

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


def _refresh_binding_mode(decision: Mapping[str, object] | None, failure: str, generation: object) -> str | None:
    if decision is None or decision.get("decision") != "refresh":
        return None
    # Earlier planners omit the generation. Compare only when the rejection
    # identified a generation and the planner echoed one.
    echoed = decision.get("generation", generation)
    if type(generation) is int and (type(echoed) is not int or echoed != generation):
        return None
    mode = decision.get("replacement_mode")
    return mode if isinstance(mode, str) and mode == _REFRESH["modes"].get(failure) else None


def _accepts_refreshed_binding(snapshot: Mapping[str, object] | None, mode: str) -> bool:
    row = _REFRESH["accepted"].get(mode)
    return snapshot is not None and row is not None and row[int(snapshot.get("mode") == "enforce")] is True


def worker_rejection(
    event: str, failure: str | None, snapshot: Mapping[str, object] | None, *, direct: bool, retried: bool
) -> str | None:
    """Decode the resident's rejection for an absent, recording or enforcing binding."""
    row = _REFRESH["rejections"].get(event, {}).get(failure)
    if row is None:
        return None
    route = row[0 if snapshot is None else 1 + int(snapshot.get("mode") == "enforce")]
    if route == "post" and not _REFRESH["post_retry"][int(direct)][int(retried)]:
        return None
    return route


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
        replacement_mode = _refresh_binding_mode(decision, SNAPSHOT_NOT_CURRENT_ERROR, generation)
        if replacement_mode is None:
            return None
        if time.monotonic() >= deadline:
            return None
        request_refresh(
            generation if isinstance(generation, int) and not isinstance(generation, bool) else None,
            deadline=deadline,
        )
        refreshed = worker._native_policy_snapshot(workspace, deadline=deadline)
    except (OSError, TimeoutError, NativePolicySnapshotError):
        return None
    finally:
        record_native_resident_client_failure_code(SNAPSHOT_NOT_CURRENT_ERROR)
        record_native_resident_client_failure_hold_key(hold_key)
    if _accepts_refreshed_binding(refreshed, replacement_mode) and time.monotonic() < deadline:
        return refreshed
    return None


def review_native_edge(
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
    workspace_policy_observed: bool = False,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
) -> dict[str, object]:
    """Retry one rejected admission after fresh ACK, within the original deadline."""
    from .hook_worker_native import _record_unavailable_native

    if evidence_plan(event_name)["edge"] == "post":
        post_tool_evidence = post_tool_evidence or PostToolEvidenceAttempt()
    else:
        post_tool_evidence = None
    snapshot = policy_snapshot
    refreshed_once = False
    fence_wait = PolicySourceFenceWait(deadline, guard_home=guard_home)
    snapshot_holder: list[Mapping[str, object] | None] = [snapshot]
    try:
        while True:
            # Only the first attempt follows the edge's preparation.
            # Any rejected admission must reacquire its binding as usual.
            observe_current_binding = workspace_policy_observed
            workspace_policy_observed = False
            try:
                return _review_native_edge_once(
                    worker,
                    payload=payload,
                    harness=harness,
                    event_name=event_name,
                    default_harness=default_harness,
                    home_dir=home_dir,
                    guard_home=guard_home,
                    workspace=workspace,
                    # A poll after a fence wait stops short of the hook deadline.
                    deadline=fence_wait.attempt_deadline,
                    claim_saved_approval=claim_saved_approval,
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
                    policy_snapshot=snapshot,
                    snapshot_holder=snapshot_holder,
                    post_tool_evidence=post_tool_evidence,
                    workspace_policy_observed=observe_current_binding,
                )
            except PolicySourceFenceBusyError:
                # The fence refused admission before any evaluation, so the same
                # request is retried as-is once it clears, within the deadline.
                attempted_snapshot = snapshot_holder[0]
                fence_wait.start()
                plan_started = time.monotonic()
                remaining_ms = 0 if deadline is None else max(0, int((deadline - plan_started) * 1000))
                decision = native_review_retry_decision(
                    guard_home=guard_home,
                    request_id=fence_wait.request_id,
                    failure_code=POLICY_SOURCE_FENCE_ERROR,
                    event_name=event_name,
                    elapsed_ms=fence_wait.elapsed_ms,
                    remaining_ms=remaining_ms,
                    refreshed_once=False,
                    publisher_enabled=False,
                    snapshot_present=attempted_snapshot is not None,
                    snapshot_enforcing=attempted_snapshot is not None and attempted_snapshot.get("mode") == "enforce",
                    generation=None,
                    deadline=deadline,
                )
                # A resident predating the review-decision action still has the
                # existing wait operation. Keep that compatibility adapter
                # fail-closed when the new decision cannot be read.
                poll_value = decision.get("poll") if decision is not None else None
                poll = poll_value if isinstance(poll_value, Mapping) else None
                if decision is None and fence_wait.pause():
                    continue
                if (
                    decision is not None
                    and decision.get("decision") == "wait"
                    and poll is not None
                    and fence_wait.pause(poll=poll, plan_started=plan_started)
                ):
                    continue
                fence_wait.abort()
                response = _record_unavailable_native(
                    worker,
                    payload,
                    harness=harness,
                    event_name=event_name,
                    reason_code=POLICY_UPDATE_PENDING_REASON_CODE,
                    guard_home=guard_home,
                    reason=POLICY_UPDATE_PENDING_REASON,
                )
                response["native_failure_code"] = POLICY_SOURCE_FENCE_ERROR
                return response
            except NativePolicyBindingRefreshError as error:
                # The native engine rejected admission; no tool or approval result
                # was accepted. Release the mutation lease before waiting for the
                # publisher. Never reset the caller deadline or retry a deny verdict.
                remaining_ms = 0 if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
                attempted_snapshot = snapshot_holder[0]
                decision = native_review_retry_decision(
                    guard_home=guard_home,
                    request_id=fence_wait.request_id,
                    failure_code=error.code,
                    event_name=event_name,
                    elapsed_ms=fence_wait.elapsed_ms,
                    remaining_ms=remaining_ms,
                    refreshed_once=refreshed_once,
                    publisher_enabled=getattr(worker, "_publish_native_policy", False) is True,
                    snapshot_present=attempted_snapshot is not None,
                    snapshot_enforcing=attempted_snapshot is not None and attempted_snapshot.get("mode") == "enforce",
                    generation=error.generation,
                    deadline=deadline,
                )
                replacement_mode = _refresh_binding_mode(decision, error.code, error.generation)
                if not refreshed_once and replacement_mode is not None and deadline is not None:
                    publisher = getattr(worker, "policy_snapshot_publisher", None)
                    request_refresh = getattr(publisher, "request_control_binding_refresh", None)
                    if callable(request_refresh) and time.monotonic() < deadline:
                        request_refresh(error.generation, deadline=deadline)
                        snapshot = worker._native_policy_snapshot(workspace, deadline=deadline)
                        if _accepts_refreshed_binding(snapshot, replacement_mode) and time.monotonic() < deadline:
                            refreshed_once = True
                            continue
                response = _record_unavailable_native(
                    worker,
                    payload,
                    harness=harness,
                    event_name=event_name,
                    reason_code="native_control_binding_unavailable",
                    guard_home=guard_home,
                    # Control-binding failures only refresh enforce bindings and
                    # stay blocking; a superseded Watch snapshot keeps recording.
                    watch_reason=_REFRESH["watch_delivery"]
                    .get(error.code, {})
                    .get(event_name, (None, None))[int(error.recording_only)],
                    deadline=deadline,
                )
                response["native_failure_code"] = error.code
                return response

    finally:
        # Close this hook's share of a fence window it waited through.
        fence_wait.finish()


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
            handoff = _REVIEW[
                claim_saved_approval,
                claimed_saved_allow_hash is not None,
                fenced is not None or unleased_binding is not None,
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
        if fenced is None:
            current_binding = (
                None if unleased_binding is None else published_binding_token(worker.policy_snapshot_publisher)
            )
            # Keep the final binding check local. A resident round trip that
            # compares two historical tokens would widen the race window
            # without observing a publication that commits during that call.
            if unleased_binding is None or current_binding != unleased_binding:
                # Reached without the lease, and a control mutation published
                # across it. Honouring this response could allow a command, or
                # claim a saved approval, against the policy being replaced.
                return _record_unavailable_native(
                    worker,
                    payload,
                    harness=harness,
                    event_name=event_name,
                    reason_code="native_command_control_fence_unavailable",
                    guard_home=guard_home,
                    structured_outage=StructuredOutage(workspace, deadline),
                )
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
                    return _record_unavailable_native(
                        worker,
                        payload,
                        harness=harness,
                        event_name=event_name,
                        reason_code="native_saved_approval_unavailable",
                        guard_home=guard_home,
                        structured_outage=StructuredOutage(workspace, deadline),
                    )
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
        return _record_unavailable_native(
            worker,
            payload,
            harness=harness,
            event_name=event_name,
            reason_code="native_review_deadline_exceeded",
            guard_home=guard_home,
            structured_outage=StructuredOutage(workspace, deadline),
        )
    except (OSError, NativePolicySnapshotError):
        if fenced is False:
            raise
        return _record_unavailable_native(
            worker,
            payload,
            harness=harness,
            event_name=event_name,
            reason_code="native_command_control_fence_unavailable",
            guard_home=guard_home,
            structured_outage=StructuredOutage(workspace, deadline),
        )

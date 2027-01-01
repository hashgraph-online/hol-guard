"""Bounded native review across acknowledged control-authority transitions."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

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


def _rejection(code: str, generation: object, snapshot: Mapping[str, object] | None) -> dict[str, object]:
    return {
        "code": code,
        "generation": generation if type(generation) is int else None,
        "enforcing": None if snapshot is None else snapshot.get("mode") == "enforce",
    }


def _retry(
    worker: _HookWorkerNativeHost,
    rejected: dict[str, object],
    event: str,
    home: Path,
    workspace: Path | None,
    deadline: float | None,
    *,
    wait: PolicySourceFenceWait | None = None,
    attempt: Callable[[Mapping[str, object] | None, float | None], dict[str, object]] | None = None,
) -> Mapping[str, object] | None:
    """Relay resident plans and publisher ACKs without serializing a live binding."""
    from ..native_hook_direct import _DRIVER
    from ..native_stdio import driver_exchange

    fresh: Mapping[str, object] | None = None
    started = time.monotonic()
    attempt_limit = deadline
    window = wait or PolicySourceFenceWait(deadline, guard_home=home)
    publisher = getattr(worker, "_publish_native_policy", False) is True
    facts = {"event": event, "post": wait is None, "publisher": publisher, "rejected": rejected}

    def respond(step: dict[str, Any]) -> dict[str, object] | None:
        nonlocal started, fresh, attempt_limit
        op = step["op"]
        if op == "plan":
            started = time.monotonic()
            remaining = max(0, int((deadline - started) * 1000)) if deadline is not None else 0
            result = window.plan(step["action"], remaining, **step["params"])
            return {"ok": True, "result": result, "remaining_ms": remaining}
        if op == "publish" and publisher and deadline is not None:
            owner = getattr(worker, "policy_snapshot_publisher", None)
            refresh = getattr(owner, "request_control_binding_refresh", None)
            if callable(refresh) and time.monotonic() < deadline:
                refresh(step["generation"], deadline=deadline)
                fresh = worker._native_policy_snapshot(workspace, deadline=deadline)
                if fresh is not None and time.monotonic() < deadline:
                    return {"ok": True, "enforcing": fresh.get("mode") == "enforce"}
        if op == "retry" and attempt is not None:
            if step["replace"] and (fresh is None or deadline is None or time.monotonic() >= deadline):
                return None
            # A refresh after a poll cannot reclaim the delivery margin.
            if attempt_limit is not None and "attempt_ms" in step:
                attempt_limit = min(attempt_limit, started + step["attempt_ms"] / 1000)
            if attempt_limit is None or time.monotonic() >= attempt_limit:
                return None
            return {"ok": True, **attempt(fresh if step["replace"] else None, attempt_limit)}
        return None

    # Cleanup time is for the pipe only. Publication, polling and admission
    # retain their original deadlines and a settled answer stays with the caller.
    limit = max(started, deadline if deadline is not None else started) + 1
    result = driver_exchange(_DRIVER, limit, {"retry_review": facts}, respond, propagate=True)
    if result and result.get("replacement") is True and deadline is not None and time.monotonic() < deadline:
        return fresh
    return None


def superseded_post_tool_snapshot(
    worker: _HookWorkerNativeHost,
    policy_snapshot: Mapping[str, object],
    event_name: str,
    *,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
) -> Mapping[str, object] | None:
    if deadline is None or time.monotonic() >= deadline or getattr(worker, "_publish_native_policy", False) is not True:
        return None
    hold_key = native_resident_client_failure_hold_key()
    try:
        rejected = _rejection(SNAPSHOT_NOT_CURRENT_ERROR, policy_snapshot.get("generation"), policy_snapshot)
        return _retry(worker, rejected, event_name, guard_home, workspace, deadline)
    except (OSError, TimeoutError, NativePolicySnapshotError):
        return None
    finally:
        record_native_resident_client_failure_code(SNAPSHOT_NOT_CURRENT_ERROR)
        record_native_resident_client_failure_hold_key(hold_key)


def review_native_edge(worker: _HookWorkerNativeHost, **request: Unpack[ReviewInputs]) -> dict[str, object]:
    """Only rejected admissions enter the retry driver. Never replay an accepted review."""
    from .hook_worker_native import _record_unavailable_native

    event, home, deadline = request["event_name"], request["guard_home"], request["deadline"]
    request["post_tool_evidence"] = (
        request.get("post_tool_evidence") or PostToolEvidenceAttempt()
        if evidence_plan(event)["edge"] == "post"
        else None
    )
    attempted = [request.get("policy_snapshot")]
    try:
        return _review_native_edge_once(worker, **request, snapshot_holder=attempted)
    except (PolicySourceFenceBusyError, NativePolicyBindingRefreshError) as initial:
        failure = initial

    wait = PolicySourceFenceWait(deadline, guard_home=home)
    completed: dict[str, object] | None = None

    def rejection() -> dict[str, object]:
        if isinstance(failure, PolicySourceFenceBusyError):
            return _rejection(POLICY_SOURCE_FENCE_ERROR, None, attempted[0])
        return _rejection(failure.code, failure.generation, attempted[0])

    def retry(fresh: Mapping[str, object] | None, limit: float | None) -> dict[str, object]:
        nonlocal completed, failure
        if completed is not None:
            return {"completed": True}
        request["workspace_policy_observed"] = False
        request["deadline"] = limit
        request["policy_snapshot"] = fresh
        try:
            completed = _review_native_edge_once(worker, **request, snapshot_holder=attempted)
            return {"completed": True}
        except (PolicySourceFenceBusyError, NativePolicyBindingRefreshError) as error:
            failure = error
            if isinstance(failure, PolicySourceFenceBusyError):
                wait.start()
            return {"rejected": rejection()}

    try:
        if isinstance(failure, PolicySourceFenceBusyError):
            wait.start()
        _retry(worker, rejection(), event, home, request["workspace"], deadline, wait=wait, attempt=retry)
        if completed is not None:
            return completed
        if isinstance(failure, PolicySourceFenceBusyError):
            wait.abort()
            code = POLICY_SOURCE_FENCE_ERROR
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
            code = failure.code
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
                .get(event, (None, None))[int(failure.recording_only)],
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
    delivery = ReviewDelivery(attempt=post_tool_evidence, claim=claim_saved_approval)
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
        if claimed_saved_allow_hash is not None:
            from ..native_hook_direct import _DRIVER
            from ..native_stdio import driver_exchange
            from .hook_worker_native import _record_native_pre_activity

            identity = claimed_saved_allow_hash

            def finalize(step: dict[str, Any]) -> dict[str, object] | None:
                nonlocal response
                if step["op"] == "activity":
                    response = _record_native_pre_activity(
                        worker,
                        harness,
                        payload,
                        response,
                        delivery.receipt,
                        recorded=delivery.activity_recorded,
                        receipt_recorded=delivery.receipt_recorded or step["receipt"],
                    )
                    return {"ok": True}
                if step["op"] == "receipt":
                    submit_edge_receipt(worker, delivery.receipt, recorded=delivery.receipt_recorded)
                    return {"ok": True}
                if step["op"] != "commit_claim":
                    return None
                # No driver round trip between sampling the binding and using it.
                if step["compare"] and published_binding_token(worker.policy_snapshot_publisher) != unleased_binding:
                    return {"ok": True, "bound": False}
                if step["receipt"]:
                    submit_edge_receipt(worker, delivery.receipt, recorded=delivery.receipt_recorded)
                spent = None
                if step["spend"]:
                    spent = native_review_settle_claimed_payload(
                        worker.store,
                        harness=harness,
                        payload=payload,
                        workspace=workspace,
                        identity=identity,
                        claimed_saved_allow_hash=identity,
                        claimed_approval_request_id=claimed_approval_request_id,
                        spend=True,
                        final_response=response,
                        spend_before_ms=None
                        if deadline is None
                        else int((time.time() + deadline - time.monotonic()) * 1000),
                    )
                return {"ok": True, "bound": True, "spent": spent}

            # A late spend must still reach the store with the original deadline.
            now = time.monotonic()
            limit = now + 60 if deadline is None else max(now + 1, deadline)
            result = driver_exchange(
                _DRIVER,
                limit,
                {
                    "finalize_claim": {
                        "event": event_name,
                        "harness": harness,
                        "claim": claim_saved_approval,
                        "unleased": fenced is None,
                        "present": unleased_binding is not None,
                        "uncertain": delivery.attempt is not None and delivery.attempt.uncertain,
                        "combined": final_pre_tool_handoff_supported(worker),
                    }
                },
                finalize,
                propagate=True,
            )
            if not result:
                return refuse(_BINDING["settlement"])
            if isinstance(result.get("response"), dict):
                return result["response"]
            if result.get("deliver") is not True:
                return refuse(result.get("failure") or _BINDING["settlement"])
        else:
            equal = binding["compare"] and published_binding_token(worker.policy_snapshot_publisher) == unleased_binding
            refusal = binding["refusal"][int(equal)]
            if refusal is not None:
                return refuse(refusal)
        if native_used:
            worker.metrics.record_route("native_resident")
        if delivery.reviewed_harness is not None:
            return admit_accepted_call(
                worker.store,
                harness=delivery.reviewed_harness,
                routes=delivery.routes,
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

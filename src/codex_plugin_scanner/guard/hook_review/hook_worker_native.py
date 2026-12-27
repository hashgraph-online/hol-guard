"""Native hook review helpers shared by the daemon hook worker."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast

from ..native_hook_direct import dispatch_native_review
from ..native_hook_edge_envelope import completed_harness_response, handoff_steps, pre_tool_handoff
from ..native_hook_render import (
    native_allowed_exact_command_block_response,
    native_posture_granted,
)
from ..native_policy_fence_window import PolicySourceFenceBusyError
from ..native_resident_client import (
    native_resident_client_failure_code,
    record_native_resident_client_failure_code,
)
from ..native_resident_decision import ResidentDecisionError
from ..native_runtime import NativeRuntimeStatus
from ..resident_evidence_edge import PostToolEvidenceAttempt, evidence_plan
from .hook_native_review_approval import pause_native_pre_tool_for_approval
from .hook_worker_native_evidence import (
    ReviewDelivery,
    StructuredOutage,
    _record_native_pre_activity,
    _record_unavailable_native,
    final_pre_tool_handoff_supported,
    submit_edge_receipt,
    submit_post_tool_edge,
)
from .hook_worker_native_review import (
    NativePolicyBindingRefreshError,
    review_native_edge,
    superseded_post_tool_snapshot,
    worker_rejection,
)
from .hook_worker_unavailable import structured_outage_overlay, unavailable_event_code


def _edge_harness_response(edge: Mapping[str, object]) -> dict[str, object]:
    """The harness response Rust rendered for the edge decision."""

    rendered = edge["harness_response"]
    if not isinstance(rendered, dict):
        raise ValueError("native_hook_edge_invalid_response")
    return completed_harness_response(rendered, edge)


_EDGE_REWRITE_UNAVAILABLE = "native_containment_rewrite_unavailable"


class _HookWorkerMetrics(Protocol):
    def record_route(self, route: str) -> None: ...


if TYPE_CHECKING:
    from ..store import GuardStore


class _HookWorkerNativeHost(Protocol):
    store: GuardStore
    daemon_origin: bool

    @property
    def metrics(self) -> _HookWorkerMetrics: ...

    @property
    def activity_writer(self) -> object | None: ...

    @property
    def policy_snapshot_publisher(self) -> object: ...

    _native_policy_snapshot: Callable[..., dict[str, object] | None]
    _native_runtime_status: Callable[[], NativeRuntimeStatus]
    _review_raw_hook_native: Callable[..., dict[str, object] | None]
    _review_native_edge_with_snapshot: Callable[..., tuple[dict[str, object], bool]]
    _record_post_tool_activity: Callable[..., None]
    _record_native_decision_receipt: Callable[[object], Mapping[str, object] | None]
    _apply_structured_unavailable_overlay: Callable[..., dict[str, object]]


def _containment_outage(
    host: _HookWorkerNativeHost,
    payload: dict[str, object],
    harness: str,
    error: ResidentDecisionError,
    guard_home: Path,
    deadline: float | None,
) -> tuple[dict[str, object], bool]:
    """The host outage answer when the resident does not route a PreToolUse call."""
    response = _record_unavailable_native(
        host,
        payload,
        harness=harness,
        event_name="PreToolUse",
        reason_code=error.code,
        guard_home=guard_home,
        deadline=deadline,
    )
    return (response, False)


class HookWorkerNativeMixin:
    """Native edge paths kept out of the worker facade."""

    def _apply_structured_unavailable_overlay(
        self: _HookWorkerNativeHost,
        response: dict[str, object],
        *,
        harness: str,
        event_name: str,
        guard_home: Path,
        workspace: Path | None,
        deadline: float | None = None,
        projection: object = None,
    ) -> dict[str, object]:
        """Withhold a managed structured destination when native proof is absent.

        This is an adapter-only overlay. It does not change the native result,
        receipt, or native availability floor. An intentionally unconfigured
        structured destination keeps the existing availability response.
        """

        overlay = structured_outage_overlay(
            harness=harness,
            event_name=event_name,
            guard_home=guard_home,
            deadline=deadline,
            workspace=workspace,
            projection=projection,
        )
        return {**response, **overlay} if overlay else response

    def _review_native_edge(
        self: _HookWorkerNativeHost,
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
        return review_native_edge(
            self,
            payload=payload,
            harness=harness,
            event_name=event_name,
            default_harness=default_harness,
            home_dir=home_dir,
            guard_home=guard_home,
            workspace=workspace,
            deadline=deadline,
            claim_saved_approval=claim_saved_approval,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            policy_snapshot=policy_snapshot,
            workspace_policy_observed=workspace_policy_observed,
            post_tool_evidence=post_tool_evidence,
        )

    # Rust owns transition request identity validation before this edge runs.
    def _review_native_edge_with_snapshot(
        self: _HookWorkerNativeHost,
        *,
        payload: dict[str, object],
        harness: str,
        event_name: str,
        default_harness: str,
        home_dir: Path,
        guard_home: Path,
        workspace: Path | None,
        deadline: float | None,
        policy_snapshot: Mapping[str, object] | None,
        recording_only: bool,
        claim_saved_approval: bool = True,
        claimed_saved_allow_hash: str | None = None,
        claimed_approval_request_id: str | None = None,
        defer_accepted_recording: bool = False,
        delivery: ReviewDelivery | None = None,
    ) -> tuple[dict[str, object], bool]:
        # Worker threads are reused, so clear any failure code left by an
        # earlier request before this review can report its own.
        record_native_resident_client_failure_code(None)
        accepted_receipt: Mapping[str, object] | None = None
        post_tool_evidence = delivery.attempt if delivery is not None else None
        if post_tool_evidence is None and evidence_plan(event_name)["edge"] == "post":
            post_tool_evidence = PostToolEvidenceAttempt()
        for retried in (False, True):
            edge, direct_answer = dispatch_native_review(
                self,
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
                defer_accepted_recording=defer_accepted_recording,
                claim_saved_approval=claim_saved_approval,
                **({"post_tool_evidence": post_tool_evidence} if post_tool_evidence is not None else {}),
            )
            if edge is not None:
                if post_tool_evidence is not None:
                    post_tool_evidence.observe_edge(direct_answer, edge.get("activity_recorded") is True)
                accepted_receipt = self._record_native_decision_receipt(edge.get("receipt"))
                if delivery is not None:
                    delivery.receipt = accepted_receipt
                    delivery.receipt_recorded = edge.get("receipt_recorded") is True
                    delivery.activity_recorded = edge.get("activity_recorded") is True
                if direct_answer:
                    return _edge_harness_response(edge), True
                break
            failure = native_resident_client_failure_code()
            route = worker_rejection(event_name, failure, policy_snapshot, direct=direct_answer, retried=retried)
            if route == "fence":
                raise PolicySourceFenceBusyError(failure)
            if route == "refresh" and failure is not None and policy_snapshot is not None:
                raise NativePolicyBindingRefreshError(
                    failure, policy_snapshot.get("generation"), recording_only=recording_only
                )
            if route != "post" or policy_snapshot is None:
                break
            refreshed = superseded_post_tool_snapshot(
                self, policy_snapshot, event_name, guard_home=guard_home, workspace=workspace, deadline=deadline
            )
            if refreshed is None:
                break
            # The tool already ran; review its result once under the binding
            # that replaced ours instead of answering PostToolUse fail-safe.
            policy_snapshot = refreshed
            recording_only = native_posture_granted(
                "recording", refreshed, harness, guard_home=guard_home, deadline=deadline
            )
            record_native_resident_client_failure_code(None)
        if edge is None:
            if post_tool_evidence is not None and post_tool_evidence.claim_outage_activity(event_name, {}):
                self._record_post_tool_activity(
                    harness=harness,
                    payload=payload,
                    event=event_name,
                )
            reason_code = unavailable_event_code(event_name)
            return (
                _record_unavailable_native(
                    self,
                    payload,
                    harness=harness,
                    event_name=event_name,
                    reason_code=reason_code,
                    guard_home=guard_home,
                    structured_outage=StructuredOutage(workspace, deadline),
                ),
                False,
            )
        native_event = str(edge["event_name"])
        native_harness = str(edge["harness"])
        # The edge's decoder admits only a mapping result.
        native_result = cast("Mapping[str, object]", edge["result"])
        receipt_recorded = edge.get("receipt_recorded") is True

        plan = evidence_plan(native_event)
        operation = plan["edge"]
        uncertain = post_tool_evidence is not None and post_tool_evidence.uncertain
        writers = plan["immediate"][int(uncertain)][int(defer_accepted_recording)]
        evidence = writers[int(final_pre_tool_handoff_supported(self))]
        if operation == "post":
            if "post" in evidence:
                if post_tool_evidence is not None:
                    post_tool_evidence.activity_submitted = True
                submit_post_tool_edge(
                    self,
                    harness=native_harness,
                    payload=payload,
                    receipt=accepted_receipt,
                    receipt_recorded=receipt_recorded or "hold_receipt" in evidence,
                    activity_recorded=edge.get("activity_recorded") is True,
                    discovery_recorded=edge.get("post_tool_discovery_recorded") is True,
                )
            return (_edge_harness_response(edge), True)

        if "receipt" in evidence:
            submit_edge_receipt(self, accepted_receipt, recorded=receipt_recorded)
            receipt_recorded = True

        def flush_final_receipt() -> None:
            # Only a combined writer still needs a frame on a failed review.
            if "flush_on_failure" in evidence:
                submit_edge_receipt(self, accepted_receipt, recorded=receipt_recorded)

        if operation == "prompt":
            if accepted_receipt is None:
                return (
                    _record_unavailable_native(
                        self,
                        payload,
                        harness=native_harness,
                        event_name=native_event,
                        reason_code="native_hook_edge_invalid_response",
                        guard_home=guard_home,
                    ),
                    False,
                )
            # The edge already carries Guard's Claude Code notice outside Watch.
            return (_edge_harness_response(edge), True)
        if operation == "review":
            # The edge queues the activity only for an answer returned as it
            # rendered it: recorded only, a custom block, or the final one.
            recorded = edge.get("activity_recorded") is True

            def finish(
                response: dict[str, object], *, activity_recorded: bool = False
            ) -> tuple[dict[str, object], bool]:
                if "stage_activity" in evidence and delivery is not None:
                    delivery.activity_recorded = activity_recorded
                if "activity" in evidence:
                    _record_native_pre_activity(
                        self,
                        native_harness,
                        payload,
                        response,
                        accepted_receipt,
                        recorded=activity_recorded,
                        receipt_recorded=receipt_recorded,
                    )
                return response, True

            route = pre_tool_handoff(edge, recording=recording_only, workspace=workspace, deadline=deadline)
            steps = handoff_steps(route)
            if not steps:
                flush_final_receipt()
                return (
                    _record_unavailable_native(
                        self,
                        payload,
                        harness=native_harness,
                        event_name=native_event,
                        reason_code="native_hook_edge_invalid_response",
                        guard_home=guard_home,
                        deadline=deadline,
                    ),
                    False,
                )
            if steps[0] == "custom_block":
                # The decoder binds this stamp to the Rust rule. Older residents
                # could decorate only the outer response with a staged note.
                rule = cast("Mapping[str, dict[str, object]]", edge["local_cli_rule"])
                block = completed_harness_response(rule["harness_response"], edge, deadline)
                return finish(block, activity_recorded=recorded)
            if steps[0] == "approval":
                response = pause_native_pre_tool_for_approval(
                    self.store,
                    harness=native_harness,
                    payload=payload,
                    native_result=native_result,
                    native_receipt=accepted_receipt,
                    workspace=workspace,
                    guard_home=guard_home,
                    home_dir=home_dir,
                    deadline=deadline,
                    claim_saved_approval=claim_saved_approval,
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
                    local_cli_rule=cast("Mapping[str, object] | None", edge.get("local_cli_rule")),
                    exact_command_block=edge.get("exact_command_block"),
                    queue_stamp=edge.get("queue_delivery"),
                    review_evidence=cast("Mapping[str, object] | None", edge.get("review_evidence")),
                )
                if delivery is not None:
                    delivery.reviewed_harness = native_harness
                return finish(completed_harness_response(response, edge, deadline))
            if steps[0] == "exact":
                edge_hint = edge.get("exact_command_block")
                command_check = native_allowed_exact_command_block_response(
                    self.store,
                    harness=native_harness,
                    payload=payload,
                    native_result=native_result,
                    workspace=workspace,
                    edge_hint=edge_hint,
                    deadline=deadline,
                )

                def unavailable(reason_code: str):
                    flush_final_receipt()
                    return (
                        _record_unavailable_native(
                            self,
                            payload,
                            harness=native_harness,
                            event_name="PreToolUse",
                            reason_code=reason_code,
                            reason="HOL Guard could not identify this command safely.",
                            guard_home=guard_home,
                            deadline=deadline,
                        ),
                        False,
                    )

                if command_check.failure_code is not None:
                    return unavailable(command_check.failure_code)
                if command_check.response is not None:
                    command_block = completed_harness_response(command_check.response, edge, deadline)
                    return finish(command_block)
            rendered = _edge_harness_response(edge)
            if steps[-1] != "rendered":
                error = ResidentDecisionError(_EDGE_REWRITE_UNAVAILABLE)
                flush_final_receipt()
                return _containment_outage(self, payload, native_harness, error, guard_home, deadline)
            return finish(rendered, activity_recorded=recorded)
        return (_edge_harness_response(edge), True)

    def _record_native_decision_receipt(self: _HookWorkerNativeHost, receipt: object) -> Mapping[str, object] | None:
        """Pass through the receipt the native edge already checked."""

        return receipt if isinstance(receipt, dict) else None

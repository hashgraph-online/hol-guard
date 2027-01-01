"""Native hook review helpers shared by the daemon hook worker."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, cast

from ..native_hook_availability import offline_availability
from ..native_hook_direct import _DRIVER as _DRIVER
from ..native_hook_direct import dispatch_native_review
from ..native_hook_render import (
    native_allowed_exact_command_block_response,
    native_posture_granted,
)
from ..native_hook_review_binding import admission_channels
from ..native_policy_fence_window import PolicySourceFenceBusyError
from ..native_resident_client import (
    native_resident_client_failure_code,
    record_native_resident_client_failure_code,
)
from ..native_runtime import NativeRuntimeStatus
from ..native_stdio import NestedExchange, driver_path, exchange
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
)
from .hook_worker_unavailable import structured_outage_overlay, unavailable_event_code


def _edge_harness_response(edge: Mapping[str, object], deadline: float | None = None) -> dict[str, object]:
    """The worker completes transition observations before handing off the reply."""
    rendered = edge["harness_response"]
    if not isinstance(rendered, dict):
        raise ValueError(_OUTAGES["invalid"]["reason_code"])
    return rendered


_OUTAGES = offline_availability()["pre_tool"]["outages"]


class _HookWorkerMetrics(Protocol):
    def record_route(self, route: str) -> None: ...


if TYPE_CHECKING:
    from typing_extensions import Unpack

    from ..store import GuardStore
    from .hook_worker_native_review import ReviewInputs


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

    def _review_native_edge(self: _HookWorkerNativeHost, **request: Unpack[ReviewInputs]) -> dict[str, object]:
        return review_native_edge(self, **request)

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
        from ..resident_evidence_dispatch import writer_methods

        accepted_edge: dict[str, object] = {}
        native_event, native_harness = event_name, harness
        limit = (deadline if deadline is not None else time.monotonic() + 60) + 1
        # The transport watchdog must outlive the resident rule lookup.
        limit += offline_availability()["resident_transport"]["edge"]["rule_seconds"]
        facts: dict[str, object] = {
            "event": event_name,
            "claim": claim_saved_approval,
            "writer": callable(getattr(self.activity_writer, writer_methods()["pre"], None)),
            "uncertain": post_tool_evidence is not None and post_tool_evidence.uncertain,
            "submitted": post_tool_evidence is not None and post_tool_evidence.activity_submitted,
            "deferred": defer_accepted_recording,
            "workspace": workspace is not None,
            "state": 0 if policy_snapshot is None else 1 + int(policy_snapshot.get("mode") == "enforce"),
        }

        def dispatch(request: dict[str, Any], nested: NestedExchange | None) -> dict[str, object]:
            nonlocal accepted_edge, accepted_receipt, native_event, native_harness
            if deadline is not None and time.monotonic() >= deadline:
                return {"ok": True, "answered": False, "uncertain": True, "skipped": True}
            edge, direct_answer = dispatch_native_review(
                self,
                operation=request,
                nested=nested,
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
            reply: dict[str, object] = {
                "ok": True,
                "answered": edge is not None,
                "failure": native_resident_client_failure_code(),
                "uncertain": post_tool_evidence is not None and post_tool_evidence.uncertain,
            }
            if edge is None:
                return reply
            accepted_edge = edge
            if post_tool_evidence is not None:
                post_tool_evidence.observe_edge(direct_answer, edge.get("activity_recorded") is True)
            accepted_receipt = self._record_native_decision_receipt(edge.get("receipt"))
            if delivery is not None:
                delivery.receipt = accepted_receipt
                delivery.receipt_recorded = edge.get("receipt_recorded") is True
                delivery.activity_recorded = edge.get("activity_recorded") is True
            if not direct_answer:
                native_event, native_harness = str(edge["event_name"]), str(edge["harness"])
                reply.update(
                    edge=edge,
                    admission={**admission_channels(self.store), "claim": delivery.claim} if delivery else None,
                    accepted=accepted_receipt is not None,
                    combined=final_pre_tool_handoff_supported(self),
                    expired=deadline is not None and time.monotonic() >= deadline,
                    recording=recording_only,
                )
            return reply

        def respond(request: dict[str, Any], nested: NestedExchange | None = None) -> dict[str, object] | None:
            nonlocal policy_snapshot, recording_only
            op = request.get("op")
            if op in ("direct", "edge"):
                return dispatch(request, nested)
            if op == "refresh" and policy_snapshot is not None:
                if deadline is not None and time.monotonic() >= deadline:
                    return {"ok": True}
                fresh = superseded_post_tool_snapshot(
                    self, policy_snapshot, event_name, guard_home=guard_home, workspace=workspace, deadline=deadline
                )
                if fresh is None:
                    return {"ok": True}
                policy_snapshot = fresh
                recording_only = native_posture_granted(
                    "recording", fresh, harness, guard_home=guard_home, deadline=deadline
                )
                record_native_resident_client_failure_code(None)
                return {"ok": True, "enforce": fresh.get("mode") == "enforce"}
            native_result = cast("Mapping[str, object]", accepted_edge["result"])
            if op == "approval":
                callback = pause_native_pre_tool_for_approval(
                    self.store,
                    harness=native_harness,
                    payload=payload,
                    native_result=native_result,
                    native_receipt=accepted_receipt,
                    nested=nested,
                    workspace=workspace,
                    guard_home=guard_home,
                    home_dir=home_dir,
                    deadline=deadline,
                    claim_saved_approval=claim_saved_approval,
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
                    local_cli_rule=cast("Mapping[str, object] | None", accepted_edge.get("local_cli_rule")),
                    exact_command_block=accepted_edge.get("exact_command_block"),
                    queue_stamp=accepted_edge.get("queue_delivery"),
                    review_evidence=cast("Mapping[str, object] | None", accepted_edge.get("review_evidence")),
                )
                return {"ok": True, "response": callback}
            if op == "exact":
                edge_hint = accepted_edge.get("exact_command_block")
                command_check = native_allowed_exact_command_block_response(
                    self.store,
                    harness=native_harness,
                    payload=payload,
                    native_result=native_result,
                    workspace=workspace,
                    edge_hint=edge_hint,
                    deadline=deadline,
                )
                return {"ok": True, "response": command_check.response, "failure": command_check.failure_code}

            if op == "post":
                if post_tool_evidence is not None:
                    post_tool_evidence.activity_submitted = True
                submitted = submit_post_tool_edge(
                    self,
                    harness=native_harness,
                    payload=payload,
                    receipt=accepted_receipt,
                    receipt_recorded=request["receipt_recorded"],
                    activity_recorded=request["activity_recorded"],
                    discovery_recorded=request["discovery_recorded"],
                    write=request["write"],
                )
                return {"ok": True, "submitted": submitted}
            if op == "post_activity":
                self._record_post_tool_activity(harness=native_harness, event=request["event"], payload=payload)
            elif op == "receipt":
                submit_edge_receipt(self, accepted_receipt, recorded=False)
            elif op == "activity":
                _record_native_pre_activity(
                    self,
                    native_harness,
                    payload,
                    request["response"],
                    accepted_receipt,
                    recorded=request["recorded"],
                    receipt_recorded=request["receipt_recorded"],
                )
            else:
                return None
            return {"ok": True}

        path = driver_path(_DRIVER, limit, self._native_runtime_status())
        result = (
            exchange(path, limit, _DRIVER, facts, respond, propagate_callback_errors=True, nested_responder=respond)
            if path
            else None
        )
        outcome: dict[str, Any] = result if isinstance(result, dict) else {}
        failure = outcome.get("failure")
        if isinstance(failure, str):
            if outcome.get("rejection") == "fence":
                raise PolicySourceFenceBusyError(failure)
            if outcome.get("rejection") == "refresh" and policy_snapshot is not None:
                raise NativePolicyBindingRefreshError(
                    failure, policy_snapshot.get("generation"), recording_only=recording_only
                )
        if outcome.get("direct") is True:
            edge = accepted_edge
            return _edge_harness_response(edge, deadline), True
        if not accepted_edge:
            if outcome.get("unavailable") is True:
                reason_code = outcome["reason_code"]
                record = outcome["record"] is True
            else:
                # A lost driver reply leaves only the packaged outage plan.
                reason_code = unavailable_event_code(event_name)
                record = post_tool_evidence is not None and post_tool_evidence.claim_outage_activity(event_name, {})
            if record and post_tool_evidence is not None:
                post_tool_evidence.activity_submitted = True
                self._record_post_tool_activity(
                    harness=harness,
                    payload=payload,
                    event=event_name,
                )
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
        response = outcome.get("response")
        if not isinstance(response, dict):
            return _record_unavailable_native(
                self,
                payload,
                harness=native_harness,
                event_name=native_event,
                reason_code=outcome.get("reason_code", _OUTAGES["invalid"]["reason_code"]),
                reason=outcome.get("reason"),
                structured_outage=StructuredOutage(workspace, deadline),
                guard_home=guard_home,
                deadline=deadline,
            ), False
        if delivery is not None:
            if outcome.get("reviewed") is True:
                delivery.reviewed_harness = native_harness
                delivery.routes = tuple(outcome["routes"])
            if "activity_recorded" in outcome:
                delivery.activity_recorded = outcome["activity_recorded"] is True
        return response, True

    def _record_native_decision_receipt(self: _HookWorkerNativeHost, receipt: object) -> Mapping[str, object] | None:
        """Pass through the receipt the native edge already checked."""

        return receipt if isinstance(receipt, dict) else None

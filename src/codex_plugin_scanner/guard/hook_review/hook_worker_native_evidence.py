"""Evidence handoff for the daemon's native hook responses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from ..native_hook_availability import (
    offline_availability,
    projected_route,
    standalone_unavailable_event,
    unavailable_reason_fields,
)
from ..native_hook_render import (
    native_render_recording_only_pre_tool,
    native_unavailable_event_response,
)
from ..native_resident_client import native_resident_client_failure_code
from ..resident_evidence_dispatch import dispatch_writer, frame_edge_facts
from ..resident_evidence_edge import writer_steps
from .hook_fail_closed import fail_closed_response
from .hook_worker_unavailable import deliver_outage, render_outage

if TYPE_CHECKING:
    from ..resident_evidence_edge import PostToolEvidenceAttempt
    from .hook_worker_native import _HookWorkerNativeHost


@dataclass
class ReviewDelivery:
    """Evidence from this call's edge, held until its final binding check."""

    reviewed_harness: str | None = None
    receipt: Mapping[str, object] | None = None
    receipt_recorded: bool = False
    activity_recorded: bool = False
    attempt: PostToolEvidenceAttempt | None = None


@dataclass(frozen=True)
class StructuredOutage:
    workspace: Path | None
    deadline: float | None


def final_pre_tool_handoff_supported(host: _HookWorkerNativeHost) -> bool:
    writer = getattr(host, "activity_writer", None)
    return getattr(type(writer), "supports_final_pre_tool_activity", False) is True


def _handoff(
    host: _HookWorkerNativeHost,
    *,
    receipt: Mapping[str, object] | None,
    receipt_recorded: bool,
    activity: dict[str, object] | None,
    activity_recorded: bool = False,
) -> None:
    # fields-v1 puts flags first, then nullable activity and its receipt.
    # A recorded receipt still links an outstanding activity.
    fields = {
        "receipt_recorded": receipt_recorded,
        "activity_recorded": activity_recorded,
        "activity": None if activity_recorded else activity,
        "receipt": receipt,
    }
    if frame_edge_facts("pre", fields):
        return
    settled = activity is not None and activity.get("settled") is True
    if not writer_steps("pre", (receipt is not None and not receipt_recorded, fields["activity"] is not None, settled)):
        return
    dispatch_writer(host.activity_writer, "pre", fields)


def submit_edge_receipt(host: _HookWorkerNativeHost, receipt: Mapping[str, object] | None, *, recorded: bool) -> None:
    if receipt is not None:
        _handoff(host, receipt=receipt, receipt_recorded=recorded, activity=None)


def submit_post_tool_edge(
    host: _HookWorkerNativeHost,
    *,
    harness: str,
    payload: Mapping[str, object],
    receipt: Mapping[str, object] | None,
    receipt_recorded: bool,
    activity_recorded: bool,
    discovery_recorded: bool = False,
) -> None:
    fields: dict[str, object] = {
        "payload": None if activity_recorded else payload,
        "receipt": None if receipt_recorded else receipt,
        "harness": harness,
    }
    if discovery_recorded:
        fields["discovery_recorded"] = True
    if frame_edge_facts("post", fields):
        return
    steps = writer_steps("post", (fields["receipt"] is not None, fields["payload"] is not None, discovery_recorded))
    if not steps:
        return
    if dispatch_writer(host.activity_writer, "post", fields):
        return
    for step in steps:
        if step == "receipt":
            submit_edge_receipt(host, receipt, recorded=receipt_recorded)
        elif step == "post":
            host._record_post_tool_activity(harness=harness, event="PostToolUse", payload=payload)


def _record_native_pre_activity(
    host: _HookWorkerNativeHost,
    harness: str,
    payload: Mapping[str, object],
    response: dict[str, object],
    receipt: Mapping[str, object] | None = None,
    *,
    recorded: bool = False,
    receipt_recorded: bool = False,
    settled: bool = True,
) -> dict[str, object]:
    _handoff(
        host,
        receipt=receipt,
        receipt_recorded=receipt_recorded,
        activity_recorded=recorded,
        activity={
            "harness": harness,
            "payload": payload,
            "response": response,
            "settled": settled,
        },
    )
    return response


def _record_unavailable_native(
    host: _HookWorkerNativeHost,
    payload: dict[str, object],
    *,
    harness: str,
    event_name: str,
    reason_code: str,
    guard_home: Path,
    watch_reason: str | None = None,
    deadline: float | None = None,
    reason: str | None = None,
    structured_outage: StructuredOutage | None = None,
) -> dict[str, object]:
    failure_code = native_resident_client_failure_code()
    reason_deadline = structured_outage.deadline if deadline is None and structured_outage is not None else deadline
    reason_fields = unavailable_reason_fields(reason, failure_code, reason_deadline)
    # Rendering the base fail-safe can outlive review. The workspace lookup
    # gets only the time left in the hook budget.
    include_structured_outage = structured_outage is not None and (
        reason_deadline is None or monotonic() < reason_deadline
    )
    render_deadline = reason_deadline if include_structured_outage else deadline
    stamps = render_outage(
        expected_event=event_name,
        resident=lambda: native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=render_deadline,
            record_post_tool_activity=False,
            record_pre_tool_activity=False,
            include_structured_outage=include_structured_outage,
            workspace=structured_outage.workspace if include_structured_outage and structured_outage else None,
            reason_code=reason_code,
            watch_continue=watch_reason is not None,
            **reason_fields,
        ),
        standalone=lambda: standalone_unavailable_event(
            payload,
            harness,
            deadline=render_deadline,
            include_structured_outage=include_structured_outage,
            reason_code=reason_code,
            **reason_fields,
        ),
    )
    plan = offline_availability()
    native_response = stamps.get("response")
    if isinstance(native_response, Mapping):
        response = dict(native_response)
    else:
        # A spent review deadline may leave neither renderer reachable. Use
        # the fixed Rust-checked envelope without starting another review.
        response = fail_closed_response(
            harness,
            event_name,
            reason=reason_fields.get("reason") or plan["outage_protocol"]["failures"].get(failure_code, plan["reason"]),
            reason_code=reason_code,
            prompt_reason=reason_fields.get("prompt_reason"),
        )
    route = plan["outage_delivery"]
    original = response
    watch = projected_route(route["watch"], stamps, {"$requested": watch_reason is not None})
    if watch == "continue" and watch_reason is not None:
        response = (
            native_render_recording_only_pre_tool(
                harness,
                reason_code=reason_code,
                reason=watch_reason,
                guard_home=guard_home,
                deadline=deadline,
            )
            or response
        )
    host.metrics.record_route("native_fail_safe")
    if event_name in route["pre_activity"]:
        _record_native_pre_activity(
            host,
            harness,
            payload,
            response,
            settled=False,
            recorded=stamps.get("activity_recorded") is True,
        )
    if structured_outage is not None:
        return deliver_outage(
            host,
            stamps,
            response,
            harness=harness,
            event_name=event_name,
            guard_home=guard_home,
            workspace=structured_outage.workspace,
            deadline=structured_outage.deadline,
            original=response is original,
        )
    return response

"""Evidence handoff for the daemon's native hook responses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from ..native_hook_availability import offline_availability, standalone_unavailable_event, unavailable_reason_fields
from ..native_hook_render import (
    native_render_recording_only_pre_tool,
    native_unavailable_event_response,
)
from ..native_resident_client import native_resident_client_failure_code
from ..native_resident_revival import native_unavailable_reason
from ..resident_evidence_dispatch import dispatch_hook_evidence, frame_edge_facts
from ..resident_evidence_edge import writer_steps
from .hook_fail_closed import fail_closed_response
from .hook_worker_unavailable import current_outage_response, note_unanswered

if TYPE_CHECKING:
    from .hook_worker_native import _HookWorkerNativeHost


@dataclass
class ReviewDelivery:
    """Evidence from this call's edge, held until its final binding check."""

    reviewed_harness: str | None = None
    receipt: Mapping[str, object] | None = None
    receipt_recorded: bool = False
    activity_recorded: bool = False
    post_tool_evidence_uncertain: bool = False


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
    submit = getattr(host.activity_writer, "submit_hook_edge_evidence", None)
    if callable(submit):
        dispatch_hook_evidence("submit_hook_edge_evidence", fields, submit)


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
    submit = getattr(host.activity_writer, "submit_post_tool_edge_evidence", None)
    if callable(submit):
        dispatch_hook_evidence("submit_post_tool_edge_evidence", fields, submit)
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
    note_unanswered(reason_code, reason_deadline)
    reason_fields = unavailable_reason_fields(reason, failure_code, reason_deadline)
    # Rendering the base fail-safe can outlive review. The workspace lookup
    # gets only the time left in the hook budget.
    include_structured_outage = structured_outage is not None and (
        reason_deadline is None or monotonic() < reason_deadline
    )
    try:
        native = native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=reason_deadline if include_structured_outage else deadline,
            record_post_tool_activity=False,
            record_pre_tool_activity=False,
            include_structured_outage=include_structured_outage,
            workspace=structured_outage.workspace if include_structured_outage and structured_outage else None,
            reason_code=reason_code,
            watch_continue=watch_reason is not None,
            **reason_fields,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        native = None
    native_response = native.get("response") if isinstance(native, dict) else None
    if not isinstance(native_response, Mapping):
        try:
            native = standalone_unavailable_event(
                payload,
                harness,
                deadline=reason_deadline if include_structured_outage else deadline,
                include_structured_outage=include_structured_outage,
                reason_code=reason_code,
                **reason_fields,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            native = None
        native_response = native.get("response") if isinstance(native, dict) else None
    if isinstance(native_response, Mapping):
        response = dict(native_response)
    else:
        # A spent review deadline may leave neither renderer reachable. Use
        # the fixed Rust-checked envelope without starting another review.
        response = fail_closed_response(
            harness,
            event_name,
            reason=reason_fields.get("reason")
            or native_unavailable_reason(failure_code, offline_availability()["reason"]),
            reason_code=reason_code,
            prompt_reason=reason_fields.get("prompt_reason"),
        )
    rust_watch_continue = native.get("watch_continue") is True if isinstance(native, dict) else False
    if (
        watch_reason is not None
        and isinstance(native_response, Mapping)
        and native is not None
        and native.get("event_name") == event_name
        and not rust_watch_continue
    ):
        # Only a superseded Watch snapshot (resident reachable) keeps recording,
        # through the resident-rendered continue; any render failure keeps the
        # fixed deny above. Real outages never take this path.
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
    if event_name == "PreToolUse":
        _record_native_pre_activity(
            host,
            harness,
            payload,
            response,
            settled=False,
            recorded=isinstance(native, dict) and native.get("activity_recorded") is True,
        )
    if structured_outage is not None:
        if native is not None and response == native_response:
            delivery = current_outage_response(native, event_name=event_name, deadline=structured_outage.deadline)
            if delivery is not None:
                return delivery
        # The renderer derives its own event. Only reuse an overlay for the
        # event that this route would have sent to the standalone projection.
        projection = native.get("structured_outage") if native and native.get("event_name") == event_name else None
        return host._apply_structured_unavailable_overlay(
            response,
            harness=harness,
            event_name=event_name,
            guard_home=guard_home,
            workspace=structured_outage.workspace,
            deadline=structured_outage.deadline,
            projection=projection,
        )
    return response

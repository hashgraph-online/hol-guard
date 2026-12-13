"""Evidence handoff for the daemon's native hook responses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ..native_hook_availability import standalone_unavailable_event
from ..native_hook_render import (
    native_render_recording_only_pre_tool,
    native_unavailable_event_response,
)
from ..native_resident_client import native_resident_client_failure_code
from ..native_resident_revival import native_unavailable_reason
from ..resident_evidence_dispatch import dispatch_hook_evidence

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
    writer = host.activity_writer
    receipt_owed = receipt is not None and not receipt_recorded
    activity_owed = activity is not None and not activity_recorded
    if writer is None or not (receipt_owed or activity_owed):
        return

    edge_submit = getattr(writer, "submit_hook_edge_evidence", None)
    if not callable(edge_submit):
        return

    dispatch_hook_evidence(
        host,
        "submit_hook_edge_evidence",
        {
            "receipt": receipt,
            "receipt_recorded": receipt_recorded,
            "activity": activity,
            "activity_recorded": activity_recorded,
        },
        edge_submit,
    )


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
    submit = getattr(host.activity_writer, "submit_post_tool_edge_evidence", None)
    if not callable(submit):
        submit_edge_receipt(host, receipt, recorded=receipt_recorded)
        if not activity_recorded and not discovery_recorded:
            host._record_post_tool_activity(harness=harness, event="PostToolUse", payload=payload)
        return
    outstanding_receipt = None if receipt_recorded else receipt
    outstanding_payload = None if activity_recorded else payload
    if outstanding_receipt is not None or outstanding_payload is not None:
        fields: dict[str, object] = {"harness": harness, "payload": outstanding_payload, "receipt": outstanding_receipt}
        if discovery_recorded:
            fields["discovery_recorded"] = True
        dispatch_hook_evidence(
            host,
            "submit_post_tool_edge_evidence",
            fields,
            submit,
        )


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
    watch_continue: bool = False,
    deadline: float | None = None,
    reason: str | None = None,
    structured_outage: StructuredOutage | None = None,
) -> dict[str, object]:
    failure_code = native_resident_client_failure_code()
    submit = getattr(host.activity_writer, "submit_pre_tool_activity", None)
    default_reason = "HOL Guard could not check this action right now. Retry the same action once."
    resolved_reason = reason or native_unavailable_reason(failure_code, default_reason)
    prompt_reason = resolved_reason if resolved_reason != default_reason else None
    try:
        native = native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=deadline,
            record_post_tool_activity=False,
            record_pre_tool_activity=event_name == "PreToolUse" and callable(submit) and not watch_continue,
            include_structured_outage=structured_outage is not None,
            reason_code=reason_code,
            reason=resolved_reason,
            prompt_reason=prompt_reason,
            watch_continue=watch_continue and event_name == "PreToolUse",
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        native = None
    native_response = native.get("response") if isinstance(native, dict) else None
    if native_response is None:
        try:
            native = standalone_unavailable_event(
                payload,
                harness,
                deadline=deadline,
                reason_code=reason_code,
                reason=resolved_reason,
                prompt_reason=prompt_reason,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            native = None
        native_response = native.get("response") if isinstance(native, dict) else None
    if not isinstance(native_response, Mapping):
        raise RuntimeError("native_hook_unavailable_event_render_failed")
    response = dict(native_response)
    rust_watch_continue = native.get("watch_continue") is True if isinstance(native, dict) else False
    if watch_continue and event_name == "PreToolUse" and not rust_watch_continue:
        # Only a superseded Watch snapshot (resident reachable) keeps recording,
        # through the resident-rendered continue; any render failure keeps the
        # fixed deny above. Real outages never take this path.
        response = (
            native_render_recording_only_pre_tool(
                harness,
                reason_code=reason_code,
                reason="Watch recorded this action without stopping it.",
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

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
from ..resident_evidence_client import ResidentEvidenceUnavailableError
from ..resident_evidence_dispatch import run_resident_evidence

if TYPE_CHECKING:
    from .hook_worker_native import _HookWorkerNativeHost


@dataclass
class ReviewDelivery:
    """Evidence from this call's edge, held until its final binding check."""

    reviewed_harness: str | None = None
    receipt: Mapping[str, object] | None = None
    capture: bool = False
    receipt_recorded: bool = False
    activity_recorded: bool = False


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

    def dispatch() -> None:
        edge_submit = getattr(writer, "submit_hook_edge_evidence", None)
        if getattr(type(writer), "supports_hook_edge_evidence", False) is True and callable(edge_submit):
            try:
                edge_submit(
                    receipt=receipt,
                    receipt_recorded=receipt_recorded,
                    activity=activity,
                    activity_recorded=activity_recorded,
                )
                return
            except ResidentEvidenceUnavailableError as error:
                if error.reason != "resident_evidence_client_hook_edge_evidence_feature_missing":
                    raise
        # Writers predating the edge handoff accept a final operation or two
        # separate submissions. Only an explicitly missing feature permits replay.
        queue_receipt = getattr(writer, "submit_native_decision_receipt", None)
        outstanding_receipt = None if receipt_recorded else receipt
        if activity is None or activity_recorded:
            if outstanding_receipt is not None and callable(queue_receipt):
                queue_receipt(receipt=outstanding_receipt)
            return
        receipt_id = receipt.get("decision_id") if receipt is not None else None
        final = getattr(writer, "submit_final_pre_tool_activity", None)
        if final_pre_tool_handoff_supported(host) and callable(final) and activity["settled"]:
            try:
                final(**activity, receipt=outstanding_receipt, receipt_id=receipt_id)
                return
            except ResidentEvidenceUnavailableError as error:
                if error.reason != "resident_evidence_client_final_pre_tool_feature_missing":
                    raise
        if (
            outstanding_receipt is not None
            and callable(queue_receipt)
            and queue_receipt(receipt=outstanding_receipt) is False
        ):
            return
        submit = getattr(writer, "submit_pre_tool_activity", None)
        if callable(submit) and not activity["settled"]:
            submit(**activity)
        elif callable(submit):
            submit(**activity, receipt_id=receipt_id)

    run_resident_evidence(host, dispatch)


def submit_edge_receipt(host: _HookWorkerNativeHost, receipt: Mapping[str, object] | None, *, recorded: bool) -> None:
    if receipt is not None:
        _handoff(host, receipt=receipt, receipt_recorded=recorded, activity=None)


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
    return response

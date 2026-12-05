"""Evidence handoff for the daemon's native hook responses."""

from __future__ import annotations

from collections.abc import Mapping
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


def final_pre_tool_handoff_supported(host: _HookWorkerNativeHost) -> bool:
    writer = getattr(host, "activity_writer", None)
    return getattr(type(writer), "supports_final_pre_tool_activity", False) is True


def submit_receipt_before_unavailable(
    host: _HookWorkerNativeHost,
    receipt: Mapping[str, object] | None,
    edge: Mapping[str, object],
    submit: object,
    deferred: bool = False,
) -> None:
    if (
        deferred
        or receipt is None
        or edge.get("event_name") != "PreToolUse"
        or edge.get("receipt_recorded") is True
        or not final_pre_tool_handoff_supported(host)
        or not callable(submit)
    ):
        return
    run_resident_evidence(host, lambda receipt=receipt: submit(receipt=receipt))


def _record_native_pre_activity(
    host: _HookWorkerNativeHost,
    harness: str,
    payload: Mapping[str, object],
    response: dict[str, object],
    receipt: Mapping[str, object] | None = None,
    *,
    recorded: bool = False,
) -> dict[str, object]:
    # Bind diagnostics to this call's accepted receipt, never the worker's
    # shared last-receipt slot (other HTTP requests may run concurrently).
    writer_type = type(host.activity_writer)
    final_submit = (
        getattr(host.activity_writer, "submit_final_pre_tool_activity", None)
        if getattr(writer_type, "supports_final_pre_tool_activity", False) is True
        else None
    )
    submit = getattr(host.activity_writer, "submit_pre_tool_activity", None)
    # An edge that queued this activity behind its receipt says so.
    if (callable(final_submit) or callable(submit)) and not recorded:
        receipt_id = receipt.get("decision_id") if receipt is not None else None
        # The hook has its verdict; the activity row records it. The writer
        # lives in the resident, so submitting here would spend a round trip
        # in front of the response rather than behind it.
        if callable(final_submit):

            def submit_ordered() -> None:
                try:
                    final_submit(
                        harness=harness,
                        payload=payload,
                        response=response,
                        settled=True,
                        receipt=receipt,
                        receipt_id=receipt_id,
                    )
                except ResidentEvidenceUnavailableError as error:
                    if error.reason != "resident_evidence_client_final_pre_tool_feature_missing" or not callable(
                        submit
                    ):
                        raise
                    queue_receipt = getattr(host.activity_writer, "submit_native_decision_receipt", None)
                    if receipt is not None and callable(queue_receipt):
                        queue_receipt(receipt=receipt)
                    submit(
                        harness=harness,
                        payload=payload,
                        response=response,
                        settled=True,
                        receipt_id=receipt_id,
                    )

            run_resident_evidence(
                host,
                submit_ordered,
            )
        elif callable(submit):
            run_resident_evidence(
                host,
                lambda: submit(
                    harness=harness,
                    payload=payload,
                    response=response,
                    settled=True,
                    receipt_id=receipt_id,
                ),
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
    if (
        event_name == "PreToolUse"
        and callable(submit)
        and (not isinstance(native, dict) or native.get("activity_recorded") is not True)
    ):
        run_resident_evidence(
            host,
            lambda: submit(
                harness=harness,
                payload=payload,
                response=response,
                settled=False,
            ),
        )
    return response

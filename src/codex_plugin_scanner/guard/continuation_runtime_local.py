"""Local approval continuation projection for daemon HTTP decisions."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping

from .codex_resume import ResumeUnavailableError, defer_request_resume_to_live_hook, retry_request_resume
from .continuation_runtime import continue_request_after_application
from .native_continuation_authority import native_live_hook_target
from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority
from .store import GuardStore


def apply_local_approval_continuation(
    *,
    store: GuardStore,
    updated: dict[str, object],
    request_id: str,
    action: str,
    harness: str,
    copy: dict[str, str],
    now: Callable[[], str],
) -> tuple[dict[str, object], dict[str, str]]:
    resolved_request = store.get_approval_request(request_id)
    if not isinstance(resolved_request, dict) or action not in {"allow", "block"}:
        return updated, copy
    if harness != "codex":
        continuation = continue_request_after_application(
            store,
            request_row=resolved_request,
            action=action,
            now=now(),
            headless=False,
        )
        harness_resume = continuation.get("harnessResume")
        if isinstance(harness_resume, dict):
            updated["harnessResume"] = harness_resume
        return updated, copy

    codex_resume = _codex_continuation(
        store=store,
        request_id=request_id,
        action=action,
        request=resolved_request,
        now=now,
    )
    if codex_resume is None:
        return updated, copy
    updated["codexResume"] = codex_resume
    store.add_event(
        "codex/thread_resume",
        {"request_id": request_id, "action": action, **codex_resume},
        now(),
    )
    try:
        projection = native_runner_authority(
            "continuation_resolution_copy",
            {
                "status": str(codex_resume.get("status") or ""),
                "message": str(codex_resume.get("message") or ""),
                "resolution_summary": str(updated.get("resolution_summary") or "Decision saved."),
                "body": copy["body"],
            },
            guard_home=store.guard_home,
        )
    except NativeRunnerAuthorityError:
        return _display_unavailable(updated)
    projected_copy = projection.get("copy")
    summary = projection.get("resolution_summary")
    display_body = projection.get("display_body")
    if (
        not isinstance(projected_copy, dict)
        or not isinstance(projected_copy.get("title"), str)
        or not isinstance(projected_copy.get("body"), str)
        or not isinstance(summary, str)
        or not isinstance(display_body, str)
    ):
        return _display_unavailable(updated)
    updated["resolution_summary"] = summary
    updated["copy"] = projected_copy
    updated["retry_hint"] = projected_copy["body"]
    return updated, {"title": projected_copy["title"], "body": display_body}


def _display_unavailable(updated: dict[str, object]) -> tuple[dict[str, object], dict[str, str]]:
    # The decision and send may already have completed. Never reuse the pre-send retry hint.
    logging.getLogger(__name__).warning("Codex continuation display unavailable")
    body = "Continuation details are unavailable. Check the original Codex chat for the outcome."
    copy = {"title": "Decision saved.", "body": body}
    updated.update(resolution_summary=body, copy=copy, retry_hint=body)
    return updated, copy


def _codex_continuation(
    *,
    store: GuardStore,
    request_id: str,
    action: str,
    request: dict[str, object],
    now: Callable[[], str],
) -> dict[str, object] | None:
    timestamp = now()
    try:
        codex_resume = defer_request_resume_to_live_hook(
            store,
            request_id=request_id,
            action=action,
            now=timestamp,
        )
    except ResumeUnavailableError:
        return {"status": "failed", "reason": "resume_unavailable"}
    if codex_resume is not None:
        return codex_resume
    operation = store.get_guard_operation_for_approval_request(request_id)
    metadata = operation.get("metadata") if isinstance(operation, dict) else None
    if (
        isinstance(metadata, Mapping)
        and native_live_hook_target(store.guard_home, metadata=metadata).process_unavailable
    ):
        continuation = continue_request_after_application(
            store,
            request_row=request,
            action=action,
            now=timestamp,
            headless=False,
        )
        retry_payload = continuation.get("codexResume")
        if isinstance(retry_payload, dict):
            return retry_payload
        return None
    try:
        return retry_request_resume(
            store,
            request_id=request_id,
            now=timestamp,
        )
    except ResumeUnavailableError:
        return {"status": "failed", "reason": "resume_unavailable"}


__all__ = ["apply_local_approval_continuation"]

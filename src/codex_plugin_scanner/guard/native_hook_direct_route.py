"""Choose the Rust direct-hook answer before the daemon edge fallback."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from .library_call_deadline import EVIDENCE_PENDING
from .native_hook_direct import native_hook_direct
from .native_post_tool_evidence import PostToolEvidenceAttempt

if TYPE_CHECKING:
    from .hook_review.hook_worker_native import _HookWorkerNativeHost

    class _HookEdgeOptions(TypedDict, total=False):
        post_tool_evidence: PostToolEvidenceAttempt


class _WorkerEvidence(TypedDict):
    edge: str
    receipt: list[str]
    claimed: list[list[list[str]]]
    settled_activity: bool


def worker_evidence(event: str) -> _WorkerEvidence:
    """Use the same packaged route for the request, response and deferred claim."""
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    rows = EVIDENCE_DELIVERY["worker"]
    return rows.get(event, rows["*"])


def native_or_daemon_edge(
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
    policy_snapshot: Mapping[str, object] | None,
    recording_only: bool,
    defer_accepted_recording: bool,
    claim_saved_approval: bool,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
) -> tuple[dict[str, object] | None, bool]:
    """Return a direct Rust edge, or the established daemon edge fallback."""

    # Only the daemon knows that an earlier hook's evidence is still queued. Recording
    # this one in the resident, by either lane, would store it ahead of that hook.
    evidence_pending = EVIDENCE_PENDING.get()
    options: _HookEdgeOptions = {"post_tool_evidence": post_tool_evidence} if post_tool_evidence is not None else {}
    direct_edge = (
        native_hook_direct(
            harness=harness,
            guard_home=guard_home,
            payload=payload,
            workspace=workspace,
            home_dir=home_dir,
            deadline=deadline,
            via_daemon=getattr(worker, "daemon_origin", False) is True,
            **options,
        )
        if claim_saved_approval and not evidence_pending
        else None
    )
    if direct_edge is not None and direct_edge.get("outcome") != "defer":
        return direct_edge, True
    defer_accepted_recording = defer_accepted_recording or (
        post_tool_evidence is not None and post_tool_evidence.uncertain
    )
    record_in_resident = not defer_accepted_recording and not evidence_pending
    edge = worker._review_raw_hook_native(
        payload=payload,
        harness=harness,
        event=event_name,
        guard_home=guard_home,
        home_dir=home_dir,
        cwd=workspace,
        source_route_harness=default_harness,
        observe_mode=recording_only,
        deadline=deadline,
        policy_snapshot=policy_snapshot,
        local_cli_rules=True,
        observe_local_cli=True,
        record_receipt=(
            record_in_resident and callable(getattr(worker.activity_writer, "submit_native_decision_receipt", None))
        ),
        # Forward only the deferral intent. Rust owns event eligibility and
        # records only an answer the resident rendered and a writer accepted.
        record_activity=record_in_resident,
        # This is a capability request for every settled PreToolUse. Rust owns
        # the decision to record only an answer it rendered and a writer took.
        record_pre_tool_activity=worker_evidence(event_name)["settled_activity"] and record_in_resident,
        containment_sink=True,
        **options,
    )
    return edge, False


__all__ = ["native_or_daemon_edge", "worker_evidence"]

"""Verify the continuation contract through the native admission and worker paths."""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path
from time import monotonic
from typing import Any

import pytest

from codex_plugin_scanner.guard import continuation_runtime
from codex_plugin_scanner.guard.codex_hook_launch_runtime import hook_processes_contained, run_isolated_hook_process
from codex_plugin_scanner.guard.codex_resume import StoreContinuationPlan
from codex_plugin_scanner.guard.continuation_contract import ContinuationOffer, execute_admitted
from codex_plugin_scanner.guard.native_continuation_authority import application_projection, offer_wire
from codex_plugin_scanner.guard.store import GuardStore
from tests.coverage_ci import under_coverage_scale
from tests.test_guard_continuation_runtime import NOW, _live_codex_wait_metadata, _seed_request

CORRELATION_ID = "gcr_018f0a0a-1234-7abc-8def-0123456789ab"


def test_invalid_correlation_and_target_are_rejected() -> None:
    with pytest.raises(ValueError, match="correlation_id"):
        ContinuationOffer("command-job-raw-id", "codex", "retry-only", False)
    with pytest.raises(ValueError, match="safe opaque"):
        ContinuationOffer(CORRELATION_ID, "codex", "session-resume", False, opaque_target_id="raw socket path")


def test_native_store_records_terminal_evidence_once_across_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    notices: list[object] = []
    monkeypatch.setattr(continuation_runtime, "notify_pending_approval_once", notices.append)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.codex_resume.run_store_continuation_plan",
        lambda *_args, **_kwargs: pytest.fail("a retry-only offer cannot resume a session"),
    )
    home = tmp_path / "retry"
    store = GuardStore(home)
    row = _seed_request(store, harness="pi", request_id="manual", metadata={})
    first, second = [
        continuation_runtime.continue_request_after_application(client, request_row=row, action="allow_once", now=NOW)
        for client in (store, GuardStore(home))
    ]
    assert first["continuationStatus"] == second["continuationStatus"] == "manual_retry_required"
    assert first["continuationEvidenceId"] == second["continuationEvidenceId"]
    assert len(store.list_events(event_name="review.continuation.attempt")) == 1
    assert len(notices) == 1


@pytest.mark.parametrize(("action", "status"), [("allow", "resumed"), ("block", "blocked_not_resumed")])
def test_attached_hook_completion_is_the_only_terminal_evidence(tmp_path: Path, action: str, status: str) -> None:
    store = GuardStore(tmp_path / "live")
    row = _seed_request(store, harness="codex", request_id="live", metadata=_live_codex_wait_metadata())
    if action == "allow":
        waiting = continuation_runtime.continue_request_after_application(
            store, request_row=row, action=action, now=NOW
        )
        assert waiting["continuationStatus"] == "waiting"
    completed = store._native_store_call(
        "record_codex_live_completion", {"request_id": "live", "action": action, "now": NOW}
    )
    assert completed is not None
    assert "waitDeadline" not in completed
    for _ in range(2):
        replay = continuation_runtime.continue_request_after_application(store, request_row=row, action=action, now=NOW)
        assert replay["continuationStatus"] == status
        assert replay["continuationEvidenceId"] == completed["continuationEvidenceId"]
    assert len(store.list_events(event_name="review.continuation.terminal")) == 1


def _worker_offer() -> ContinuationOffer:
    return ContinuationOffer(CORRELATION_ID, "codex", "session-resume", False, opaque_target_id="target-1")


def test_failure_evidence_needs_no_second_runtime_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    offer = _worker_offer()

    def unavailable(*_args: object, **_kwargs: object) -> None:
        pytest.fail("no validation call after adapter failure")

    def fail_before_dispatch(*_args: object, **_kwargs: object) -> None:
        monkeypatch.setattr("codex_plugin_scanner.guard.continuation_contract.application_projection", unavailable)
        raise RuntimeError("worker unavailable")

    monkeypatch.setattr("codex_plugin_scanner.guard.codex_resume.run_store_continuation_plan", fail_before_dispatch)
    result = execute_admitted(
        offer,
        store_plan=StoreContinuationPlan(str(tmp_path), "unavailable", NOW),
        action="allow_once",
        timeout_seconds=1,
        cancelled=lambda: False,
        dispatch=None,
    )
    assert result.status == "failed"
    assert result.reason == "continuation_adapter_failed"


def test_bounded_adapter_cancels_a_hung_worker_and_records_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    offer = _worker_offer()
    dispatch = application_projection(
        "dispatch", offer=offer_wire(offer), action="allow_once", now=NOW, attached_hook_waits=True
    )

    def hung_preflight(*_args: object, deadline: float, **_kwargs: object) -> None:
        child = run_isolated_hook_process(
            (sys.executable, "-I", "-c", "import time; time.sleep(10)"),
            input_text="",
            cwd=tmp_path,
            environment={},
            deadline_monotonic=deadline,
            bounded_input=True,
        )
        assert child.timed_out and not child.containment_failed
        raise RuntimeError("preflight timeout")

    monkeypatch.setattr("codex_plugin_scanner.guard.codex_resume.run_store_continuation_plan", hung_preflight)
    started = monotonic()
    result = execute_admitted(
        offer,
        store_plan=StoreContinuationPlan(str(tmp_path), "timeout", NOW),
        action="allow_once",
        timeout_seconds=0.02,
        cancelled=lambda: False,
        dispatch=dispatch,
    )
    assert monotonic() - started < 0.2 * under_coverage_scale(5.0)
    assert result.status == "failed"
    assert result.reason == "continuation_adapter_timeout"
    assert result.completed_at == datetime.fromisoformat(NOW)
    assert result.evidence_id == dispatch["timeout"]["evidence_id"]
    assert hook_processes_contained()


def test_failed_attempt_persistence_never_populates_the_in_memory_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "failed-write")
    row = _seed_request(store, harness="pi", request_id="write", metadata={})
    submit = continuation_runtime.continuation_store_call
    attempts: list[str] = []
    notices: list[object] = []
    monkeypatch.setattr(continuation_runtime, "notify_pending_approval_once", notices.append)

    def interrupt(client: GuardStore, call: str, **args: Any) -> dict[str, Any]:
        if call == "store_finalize_current":
            attempts.append(args["result"]["evidence_id"])
            if len(attempts) <= 2:
                raise RuntimeError("store unavailable")
        return submit(client, call, **args)

    monkeypatch.setattr(continuation_runtime, "continuation_store_call", interrupt)
    # Each abandoned claim expires before the next attempt.
    for now in (NOW, "2026-08-24T12:00:31+00:00"):
        with pytest.raises(RuntimeError, match="store unavailable"):
            continuation_runtime.continue_request_after_application(
                store, request_row=row, action="allow_once", now=now
            )
        assert not store.list_events(event_name="review.continuation.attempt")
        assert not notices
    saved = continuation_runtime.continue_request_after_application(
        store, request_row=row, action="allow_once", now="2026-08-24T12:01:02+00:00"
    )
    assert len(set(attempts)) == 3
    assert saved["continuationEvidenceId"] == attempts[-1]
    assert len(notices) == 1

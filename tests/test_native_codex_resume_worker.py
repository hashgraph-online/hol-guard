"""A worker retry reuses the durable send outcome without notifying the chat twice."""

import json
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard.codex_resume import StoreContinuationPlan, run_store_continuation_plan
from codex_plugin_scanner.guard.continuation_contract import (
    ContinuationCoordinator,
    ContinuationOffer,
    ContinuationResult,
    ContinuationStatus,
)
from codex_plugin_scanner.guard.continuation_runtime import continue_request_after_application
from codex_plugin_scanner.guard.native_continuation_authority import application_projection, offer_wire
from codex_plugin_scanner.guard.store import GuardStore
from tests.codex_app_server_fake import codex_app_server
from tests.test_guard_codex_resume_endpoints import _request, _seed_codex_operation


def test_store_coordinator_sends_once_without_python_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("coordinator"), now)

    def unexpected_spawn(*_args: object) -> None:
        pytest.fail("store continuations must use the isolated native client")

    with codex_app_server() as server:
        _seed_codex_operation(
            store, request_id="coordinator", socket_path=server.socket_path, status="approval_wait_timeout"
        )
        store.resolve_approval_request(
            "coordinator", resolution_action="allow", resolution_scope="artifact", reason="reviewed", resolved_at=now
        )
        row = store.get_approval_request("coordinator")
        assert row is not None
        monkeypatch.setattr("multiprocessing.get_context", unexpected_spawn)
        first, replay = [
            continue_request_after_application(store, request_row=row, action="allow_once", now=now, headless=False)
            for _ in range(2)
        ]
        assert first["continuationStatus"] == replay["continuationStatus"] == "resumed"
        assert first["continuationEvidenceId"] == replay["continuationEvidenceId"]
        assert len(server.continuations()) == 1


@pytest.mark.parametrize(
    ("status", "cancel", "expected"),
    [
        ("resumed", True, "accepted"),
        ("already_resumed", True, "accepted"),
        ("failed", True, "continuation_cancelled"),
        ("manual_retry_required", False, "continuation_adapter_timeout"),
    ],
)
@pytest.mark.parametrize("legacy", [False, True])
def test_worker_reply_racing_client_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: ContinuationStatus,
    cancel: bool,
    expected: str,
    legacy: bool,
) -> None:
    now = datetime.now(timezone.utc)
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000001",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-5ea53fd7828d937ba78623f4265fcfc3",
        original_hook_attached=False,
    )
    coordinator = ContinuationCoordinator[object](
        store_plan=StoreContinuationPlan(str(tmp_path), "race", now.isoformat()),
    )
    clock = SimpleNamespace(monotonic=lambda: 10.0)
    sent = threading.Event()

    def reply(*_args: object, **_kwargs: object) -> ContinuationResult:
        sent.set()
        clock.monotonic = lambda: 11.0
        return ContinuationResult(offer.correlation_id, offer.capability, status, "accepted", now, "evidence_123")

    monkeypatch.setattr("codex_plugin_scanner.guard.continuation_contract.time", clock)
    monkeypatch.setattr("codex_plugin_scanner.guard.codex_resume.run_store_continuation_plan", reply)
    dispatch = application_projection(
        "dispatch", offer=offer_wire(offer), action="allow_once", now=now.isoformat(), attached_hook_waits=False
    )
    if legacy:
        dispatch.pop("worker_outcomes", None)
    result = coordinator.execute_admitted(
        offer, action="allow_once", timeout_seconds=1.0, cancelled=lambda: sent.is_set() and cancel, dispatch=dispatch
    )
    assert sent.is_set()
    assert result.reason == expected
    assert result.status == (status if expected == "accepted" else "failed")


def test_legacy_worker_preparation_uses_adapter_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000001",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-5ea53fd7828d937ba78623f4265fcfc3",
        original_hook_attached=False,
    )
    store.add_approval_request(_request("legacy"), now)
    coordinator = ContinuationCoordinator[object](
        store_plan=StoreContinuationPlan(str(store.guard_home), "legacy", now),
        record_attempt=lambda *_args: None,
        notify_manual_retry=lambda *_args: None,
    )
    clock = SimpleNamespace(monotonic=lambda: 10.0)

    def expire(op: str, **fields: object) -> None:
        assert op == "prepare_worker"
        assert fields["deadline_monotonic"] == 10.5
        clock.monotonic = lambda: 10.5
        raise ValueError("native_runner_authority_timed_out")

    monkeypatch.setattr("codex_plugin_scanner.guard.continuation_contract.time", clock)
    monkeypatch.setattr("codex_plugin_scanner.guard.codex_resume.application_projection", expire)
    result = coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=0.5)
    assert result.reason == "continuation_adapter_timeout"


@pytest.mark.parametrize("outcome", ["sent", "missing_socket", "lost_ack"])
def test_resident_settles_after_waiting_client_is_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    from codex_plugin_scanner.guard import continuation_runtime

    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("cancel-worker"), now)
    cancelled = threading.Event()
    release = threading.Event()
    accepted: list[float] = []

    def delay_reply() -> None:
        accepted.append(time.monotonic())
        cancelled.set()
        assert release.wait(12)

    authority = continuation_runtime.native_runner_authority

    def guarded_authority(kind: str, *args: Any, **kwargs: Any) -> object:
        if kind == "continuation_pending_claim" and cancelled.is_set() and not release.is_set():
            pytest.fail("lost replies must not start another pending projection")
        return authority(kind, *args, **kwargs)

    monkeypatch.setattr(continuation_runtime, "native_runner_authority", guarded_authority)
    with codex_app_server(before_continue_reply=delay_reply) as server:
        _seed_codex_operation(
            store, request_id="cancel-worker", socket_path=server.socket_path, status="approval_wait_timeout"
        )
        store.resolve_approval_request(
            "cancel-worker", resolution_action="allow", resolution_scope="artifact", reason="reviewed", resolved_at=now
        )
        row = store.get_approval_request("cancel-worker")
        assert row is not None
        try:
            result = continue_request_after_application(
                store,
                request_row=row,
                action="allow_once",
                now=now,
                timeout_seconds=5.0 if outcome == "lost_ack" else 10.0,
                cancelled=cancelled.is_set,
                headless=False,
            )
            assert cancelled.is_set()
            assert time.monotonic() - accepted[0] < 4
            assert result["continuationStatus"] == "waiting"
            assert not store.list_events(event_name="review.continuation.attempt")
            if outcome != "lost_ack":
                release.set()
            deadline = time.monotonic() + 8
            expected = "failed" if outcome == "lost_ack" else "sent"
            while (store.get_request_resume("cancel-worker") or {}).get("status") != expected:
                assert time.monotonic() < deadline, "resident did not settle the accepted send"
                time.sleep(0.05)
        finally:
            release.set()
        if outcome == "missing_socket":
            server.socket_path.unlink()

            def interrupted(*_args: object, **_kwargs: object) -> None:
                raise RuntimeError("interrupted recovery")

            with monkeypatch.context() as crash:
                crash.setattr(continuation_runtime, "_persist_attempt", interrupted)
                with pytest.raises(RuntimeError, match="interrupted recovery"):
                    continue_request_after_application(
                        store, request_row=row, action="allow_once", now="2026-05-19T10:00:31+00:00", headless=False
                    )
        replay = continue_request_after_application(
            store,
            request_row=row,
            action="allow_once",
            now="2026-05-19T10:01:02+00:00",
            headless=False,
            cancelled=cancelled.is_set,
        )
        if outcome == "lost_ack":
            assert replay["continuationStatus"] == "failed"
            assert replay["continuationReason"] == "codex_app_server_unconfirmed"
        else:
            assert replay["continuationStatus"] == "already_resumed"
        assert len(store.list_events(event_name="review.continuation.attempt")) == 1
        assert len(server.continuations()) == 1


def test_worker_projects_one_send_and_one_replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("worker"), now)
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000001",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-5ea53fd7828d937ba78623f4265fcfc3",
        original_hook_attached=False,
    )
    plan = StoreContinuationPlan(str(store.guard_home), "worker", now)
    stale = replace(offer, opaque_target_id="target-another-thread")

    def unexpected_projection(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the worker must not revalidate a completed send against the default home")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.continuation_contract.application_projection", unexpected_projection
    )
    with codex_app_server() as server:
        _seed_codex_operation(
            store, request_id="worker", socket_path=server.socket_path, status="approval_wait_timeout"
        )
        store.resolve_approval_request(
            "worker", resolution_action="allow", resolution_scope="artifact", reason="reviewed", resolved_at=now
        )
        with monkeypatch.context() as blocked:
            blocked.setattr("codex_plugin_scanner.guard.codex_resume.GuardStore", unexpected_projection)
            refused = run_store_continuation_plan(plan, offer, "block", 5.0)
            missing = tmp_path / "unprepared"
            with pytest.raises(RuntimeError, match="continuation_worker_unavailable"):
                run_store_continuation_plan(
                    StoreContinuationPlan(str(missing), "worker", now), offer, "allow_once", 5.0
                )
            assert not missing.exists()
        assert refused.status == "manual_retry_required"
        assert not server.continuations()
        mismatch = run_store_continuation_plan(plan, stale, "allow_once", 5.0)
        assert mismatch.status == "failed"
        assert store.get_request_resume("worker") is None
        assert not server.continuations()
        worker = application_projection(
            "prepare_worker", guard_home=store.guard_home, offer=offer_wire(offer), action="allow_once", now=now
        )
        with monkeypatch.context() as admitted:
            admitted.setattr("codex_plugin_scanner.guard.codex_resume.application_projection", unexpected_projection)
            first = run_store_continuation_plan(plan._replace(worker=worker), offer, "allow_once", 5.0)
        second = run_store_continuation_plan(plan, offer, "allow_once", 5.0)
        assert run_store_continuation_plan(plan, stale, "allow_once", 5.0).status == "failed"
        assert len(server.continuations()) == 1
    assert first.status == "resumed"
    assert second.status == "already_resumed"
    assert first.correlation_id == second.correlation_id == offer.correlation_id
    assert first.evidence_id != second.evidence_id


def test_worker_rechecks_the_saved_decision_before_sending(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("blocked-worker"), now)
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000002",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-5ea53fd7828d937ba78623f4265fcfc3",
        original_hook_attached=False,
    )
    with codex_app_server() as server:
        _seed_codex_operation(store, request_id="blocked-worker", socket_path=server.socket_path)
        store.resolve_approval_request(
            "blocked-worker", resolution_action="block", resolution_scope="artifact", reason="blocked", resolved_at=now
        )
        result = run_store_continuation_plan(
            StoreContinuationPlan(str(store.guard_home), "blocked-worker", now), offer, "allow_once", 5.0
        )
        assert not server.continuations()
    assert result.status == "failed"
    assert result.reason == "codex_app_server_failed"
    assert store.get_request_resume("blocked-worker") is None


@pytest.mark.parametrize("key", ["conversationId", "conversation_id"])
def test_conversation_only_target_preserves_manual_retry(tmp_path: Path, key: str) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("conversation"), now)
    _seed_codex_operation(store, request_id="conversation", socket_path=None)
    store.resolve_approval_request(
        "conversation", resolution_action="allow", resolution_scope="artifact", reason="reviewed", resolved_at=now
    )
    with sqlite3.connect(store.path) as connection:
        connection.execute("update guard_operations set metadata_json = ?", (json.dumps({key: "thread-1"}),))
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000003",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-5ea53fd7828d937ba78623f4265fcfc3",
        original_hook_attached=False,
    )
    result = run_store_continuation_plan(
        StoreContinuationPlan(str(store.guard_home), "conversation", now), offer, "allow_once", 5.0
    )
    assert result.status == "manual_retry_required"
    assert result.reason == "session_not_found"

"""A Codex hook that waits for approval is released when the user allows it."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from codex_plugin_scanner.guard.approvals import apply_approval_resolution
from codex_plugin_scanner.guard.codex_live_decision import complete_codex_live_decision
from codex_plugin_scanner.guard.continuation_runtime_local import apply_local_approval_continuation
from codex_plugin_scanner.guard.live_process_identity import (
    CODEX_BROWSER_WAIT_PROCESS_KEY,
    CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY,
    current_process_identity,
    process_start_token,
)
from tests.native_review_codex_live_wait_support import (
    _HARNESS,
    _allow_from_cloud,
    _allow_once,
    _bulk_allow_once,
    _daemon_revalidates,
    _hook_payload,
    _hook_worker,
    _live_wait,
    _review,
    _snapshot,
    _workspace,
)


@pytest.mark.parametrize(
    "allow", [_allow_once, _allow_from_cloud, _bulk_allow_once], ids=["local", "cloud-review", "bulk"]
)
def test_an_allow_once_passes_the_daemon_revalidation_and_resumes_the_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path, allow: Any
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    review = _review(worker, tmp_path, workspace, _live_wait())
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)

    allow(store, request_id, workspace)
    fresh_allow_authorized = _daemon_revalidates(worker, store, tmp_path, request_id)
    resolved = store.get_approval_request(request_id)
    assert resolved is not None
    completed = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=str(resolved["resolved_at"]),
        fresh_allow_authorized=fresh_allow_authorized,
    )

    assert fresh_allow_authorized is True
    assert completed["completed"] is True, completed
    continuation = completed["continuation"]
    assert isinstance(continuation, dict)
    assert continuation["continuationStatus"] == "resumed"


def test_a_silent_review_resumes_the_waiting_hook_after_a_cloud_review_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    # The default blocked-request mode answers with the silent block. Its
    # approval link holds the Codex bridge's wait, so the queued row must carry
    # that wait: otherwise the call times out into a manual retry and an
    # approval never releases it.
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch, blocked_request_mode="safe-alternative")
    review = _review(worker, tmp_path, workspace, _live_wait())
    assert review.get("prompted") is False, review
    pending = store.list_approval_requests(status="pending")
    assert len(pending) == 1
    request_id = str(pending[0]["request_id"])
    assert request_id in json.dumps(review)
    row = store.get_approval_request(request_id)
    assert row is not None
    snapshot = _snapshot(row)
    assert snapshot is not None and snapshot["capability"] == "suspended-response", snapshot
    assert store.get_request_resume(request_id) is not None

    _allow_from_cloud(store, request_id, workspace)
    fresh_allow_authorized = _daemon_revalidates(worker, store, tmp_path, request_id)
    resolved = store.get_approval_request(request_id)
    assert resolved is not None
    completed = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=str(resolved["resolved_at"]),
        fresh_allow_authorized=fresh_allow_authorized,
    )
    assert fresh_allow_authorized is True
    assert completed["completed"] is True, completed
    continuation = completed["continuation"]
    assert isinstance(continuation, dict)
    assert continuation["continuationStatus"] == "resumed"


def test_a_cloud_review_allow_does_not_release_a_different_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    review = _review(worker, tmp_path, workspace, _live_wait())
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)
    _allow_from_cloud(store, request_id, workspace)
    resolved = store.get_approval_request(request_id)
    assert resolved is not None

    replayed = worker.review_http_payload(
        payload=_hook_payload(workspace),
        params={},
        default_harness=_HARNESS,
        home_dir=tmp_path / "home",
        guard_home=store.guard_home,
        workspace=workspace,
        claim_saved_approval=False,
        claimed_saved_allow_hash=str(resolved["artifact_hash"]),
        claimed_approval_request_id="another-request",
    )

    output = replayed["hookSpecificOutput"]
    assert isinstance(output, dict)
    assert output["permissionDecision"] == "deny"


def test_allowing_a_waiting_codex_review_releases_the_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)

    review = _review(worker, tmp_path, workspace, _live_wait())
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)
    row = store.get_approval_request(request_id)
    assert row is not None
    snapshot = _snapshot(row)
    assert snapshot is not None
    assert snapshot["capability"] == "suspended-response"
    assert snapshot["hookAttached"] is True
    operation = store.get_guard_operation_for_approval_request(request_id)
    assert operation is not None
    assert operation["status"] == "waiting_on_approval"

    _allow_once(store, request_id, workspace)
    resolved = store.get_approval_request(request_id)
    assert resolved is not None
    completed = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=str(resolved["resolved_at"]),
        fresh_allow_authorized=True,
    )

    assert completed["completed"] is True, completed
    assert completed["action"] == "allow"
    continuation = completed["continuation"]
    assert isinstance(continuation, dict)
    assert continuation["continuationStatus"] == "resumed"


def test_wait_budget_is_bounded_by_the_bridge_and_the_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)

    review = _review(worker, tmp_path, workspace, _live_wait(timeout_seconds=30))
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)
    operation = store.get_guard_operation_for_approval_request(request_id)
    assert operation is not None
    metadata = operation["metadata"]
    assert isinstance(metadata, dict)
    assert metadata["codex_browser_wait_timeout_seconds"] == 30


@pytest.mark.parametrize(
    "wait",
    [
        None,
        {CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120},
        {CODEX_BROWSER_WAIT_PROCESS_KEY: {"pid": 1, "startToken": "posix:not-this-process"}},
        {
            CODEX_BROWSER_WAIT_PROCESS_KEY: {"pid": 1, "startToken": "posix:not-this-process"},
            CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120,
        },
    ],
    ids=["no-bridge", "no-process", "no-budget", "other-process"],
)
def test_a_review_without_a_live_waiting_bridge_stays_a_manual_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path, wait: dict[str, object] | None
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)

    review = _review(worker, tmp_path, workspace, wait)
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)
    row = store.get_approval_request(request_id)
    assert row is not None
    snapshot = _snapshot(row)
    assert snapshot is not None
    assert snapshot["capability"] == "retry-only"
    assert store.get_guard_operation_for_approval_request(request_id) is None


def test_the_request_its_waiting_operation_and_resume_record_are_one_store_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    native_store_call = store._native_store_call
    writes: list[str] = []

    def record(method: str, args: dict[str, object]) -> object:
        observed_method = method
        observed_args = args
        if method == "hook_review_pause_effect":
            effect_args = args
            if isinstance(effect_args, dict):
                observed_method = str(effect_args.get("method"))
                nested_args = effect_args.get("args")
                if isinstance(nested_args, dict):
                    observed_args = nested_args
        if observed_method in {
            "queue_native_review",
            "link_codex_live_wait",
            "upsert_guard_session",
            "upsert_guard_operation",
        }:
            writes.append(observed_method)
            if observed_method == "queue_native_review":
                # The hook sends the raw payload; Rust extracts and validates
                # the bridge facts before building the wait.
                payload = cast("dict[str, object]", observed_args["codex_live_wait_payload"])
                assert set(payload) >= {
                    "guard_codex_browser_wait_process",
                    "guard_codex_browser_wait_timeout_seconds",
                }
                assert "codex_live_wait_facts" not in observed_args
                assert "codex_live_wait" not in observed_args
        return native_store_call(method, args)

    monkeypatch.setattr(store, "_native_store_call", record)
    request_id = _review(worker, tmp_path, workspace, _live_wait())["approval_request_id"]
    assert isinstance(request_id, str)
    # The operation is written before the request in the same transaction,
    # so the request is never approvable without it.
    assert writes == ["queue_native_review"]
    session = store.get_guard_session(f"codex-hook-{request_id}")
    assert session is not None
    assert (session["harness"], session["status"], session["capabilities"]) == (
        "codex",
        "waiting_on_approval",
        ["approval-resolution"],
    )
    operation = store.get_guard_operation_for_approval_request(request_id)
    assert operation is not None
    assert operation["session_id"] == session["session_id"]
    assert operation["metadata"]["codex_hook_waits_for_browser_approval"] is True
    with store._connect() as connection:
        resume = connection.execute(
            "select operation_id, status from guard_request_resumes where request_id = ?", (request_id,)
        ).fetchone()
    assert tuple(resume) == (operation["operation_id"], "pending")


def test_a_wait_that_cannot_be_linked_is_queued_as_a_manual_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    native_store_call = store._native_store_call

    def unlinkable(method: str, args: dict[str, object]) -> object:
        observed_method = method
        observed_args = args
        if method == "hook_review_pause_effect":
            effect_args = args.get("args")
            if isinstance(effect_args, dict):
                observed_method = str(args.get("method"))
                observed_args = effect_args
        if observed_method == "queue_native_review":
            # An older hook's prebuilt wait the resident refuses to link; the
            # queue write still runs.
            rewritten = {key: value for key, value in observed_args.items() if key != "codex_live_wait_payload"}
            rewritten["codex_live_wait"] = {"workspace": None}
            args = {**args, "args": rewritten} if method == "hook_review_pause_effect" else rewritten
        return native_store_call(method, args)

    monkeypatch.setattr(store, "_native_store_call", unlinkable)
    review = _review(worker, tmp_path, workspace, _live_wait())
    request_id = review["approval_request_id"]
    assert isinstance(request_id, str)
    row = store.get_approval_request(request_id)
    assert row is not None
    snapshot = _snapshot(row)
    assert snapshot is not None
    assert snapshot["capability"] == "retry-only"
    assert store.get_guard_operation_for_approval_request(request_id) is None


def test_a_block_the_waiting_hook_already_completed_is_not_recorded_again_after_it_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    bridge = subprocess.Popen(["sleep", "60"])
    try:
        start_token = process_start_token(bridge.pid)
        assert start_token is not None
        review = _review(
            worker,
            tmp_path,
            workspace,
            {
                CODEX_BROWSER_WAIT_PROCESS_KEY: {"pid": bridge.pid, "startToken": start_token},
                CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120,
            },
        )
        request_id = review["approval_request_id"]
        assert isinstance(request_id, str)
        row = store.get_approval_request(request_id)
        assert row is not None
        apply_approval_resolution(
            store=store,
            request_id=request_id,
            action="block",
            scope="artifact",
            workspace=str(workspace),
            reason="block",
            persist_policy=None,
            scope_contract_version=str(row["scope_contract_version"]),
            scope_contract_digest=str(row["scope_contract_digest"]),
        )
        resolved = store.get_approval_request(request_id)
        assert resolved is not None
        completed = complete_codex_live_decision(store, request_id=request_id, now=str(resolved["resolved_at"]))
        assert completed["completed"] is True, completed
    finally:
        bridge.kill()
        bridge.wait()
    recorded = store.get_request_resume(request_id)
    assert recorded is not None
    assert recorded["continuation_capability"] == "suspended-response"
    assert recorded["continuation_status"] == "blocked_not_resumed"

    # The daemon's decision handler continues the request after the bridge has
    # already consumed the block and exited, so it sees no live hook.
    later = (datetime.fromisoformat(str(resolved["resolved_at"])) + timedelta(seconds=1)).isoformat()
    updated, _ = apply_local_approval_continuation(
        store=store,
        updated={},
        request_id=request_id,
        action="block",
        harness="codex",
        copy={"title": "Decision saved.", "body": "Return to Codex."},
        now=lambda: later,
    )

    after = store.get_request_resume(request_id)
    assert after is not None
    assert after["continuation_capability"] == "suspended-response"
    assert after["continuation_offer_hash"] == recorded["continuation_offer_hash"]
    assert after["continuation_evidence"] == recorded["continuation_evidence"]
    codex_resume = updated.get("codexResume")
    assert isinstance(codex_resume, dict)
    assert codex_resume.get("capability") == "suspended-response"
    with sqlite3.connect(store.path) as connection:
        terminals = connection.execute(
            "select count(*) from guard_events where event_name = 'review.continuation.terminal'"
        ).fetchone()[0]
    assert terminals == 1


def test_a_retry_folded_into_the_pending_row_releases_the_retrying_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    workspace = _workspace(tmp_path)
    worker, store = _hook_worker(tmp_path, monkeypatch)
    earlier_bridge = subprocess.Popen(["sleep", "60"])
    try:
        start_token = process_start_token(earlier_bridge.pid)
        assert start_token is not None
        first = _review(
            worker,
            tmp_path,
            workspace,
            {
                CODEX_BROWSER_WAIT_PROCESS_KEY: {"pid": earlier_bridge.pid, "startToken": start_token},
                CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120,
            },
        )
    finally:
        earlier_bridge.kill()
        earlier_bridge.wait()

    retry = _review(worker, tmp_path, workspace, _live_wait())
    request_id = retry["approval_request_id"]
    assert request_id == first["approval_request_id"]
    operation = store.get_guard_operation_for_approval_request(request_id)
    assert operation is not None
    metadata = operation["metadata"]
    assert isinstance(metadata, dict)
    assert metadata["codex_browser_wait_process"] == current_process_identity()

    _allow_once(store, request_id, workspace)
    resolved = store.get_approval_request(request_id)
    assert resolved is not None
    completed = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=str(resolved["resolved_at"]),
        fresh_allow_authorized=True,
    )

    assert completed["completed"] is True, completed
    continuation = completed["continuation"]
    assert isinstance(continuation, dict)
    assert continuation["continuationStatus"] == "resumed"

"""A Codex hook that waits for approval is released when the user allows it."""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from codex_plugin_scanner.guard.approval_gate import ApprovalGateInput
from codex_plugin_scanner.guard.approval_gate import update_settings as update_approval_gate_settings
from codex_plugin_scanner.guard.approval_scope_support import request_scope_contract
from codex_plugin_scanner.guard.approvals import apply_approval_resolution, bulk_allow_read_only_once
from codex_plugin_scanner.guard.codex_live_decision import (
    complete_codex_live_decision,
    resolve_codex_live_allow_authority,
)
from codex_plugin_scanner.guard.continuation_contract import ContinuationOffer
from codex_plugin_scanner.guard.continuation_payload import offer_hash
from codex_plugin_scanner.guard.continuation_runtime import _stored_continuation_replay
from codex_plugin_scanner.guard.continuation_runtime_local import apply_local_approval_continuation
from codex_plugin_scanner.guard.continuation_snapshot import validated_continuation_snapshot
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.live_process_identity import (
    CODEX_BROWSER_WAIT_PROCESS_KEY,
    CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY,
    current_process_identity,
    process_start_token,
)
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_event_receipts import EXACT_CLOUD_AUTHORITY_KIND
from tests.native_pretool_edge_fixtures import canonical_receipt_bytes
from tests.native_review_evidence_support import with_review_evidence
from tests.test_codex_live_decision_revalidation import revalidate_codex_live_allow
from tests.test_native_command_observations import _edge, _observations, _receipt

_HARNESS = "codex"
_GATE_PASSWORD = "live-wait-bulk-password"


def _hook_payload(workspace: Path) -> dict[str, object]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "codex-session",
        "tool_use_id": "tool-1",
        "tool_name": "Bash",
        "tool_input": {"command": "cat package.json"},
        "cwd": str(workspace),
    }


def _hook_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocked_request_mode: str = "ask"
) -> tuple[HookWorker, GuardStore]:
    from codex_plugin_scanner.guard.config import update_guard_settings

    observations = _observations()
    result = _edge(observations)["result"]
    result.update(minimum_action="review", action={"action_type": "unknown"})
    receipt = _receipt(observations)
    receipt["harness"] = _HARNESS

    def review_raw_hook_native(*_args: object, **kwargs: object) -> dict[str, object]:
        bound_receipt = copy.deepcopy(receipt)
        bound_receipt["decision_id"] = hashlib.sha256(canonical_receipt_bytes(bound_receipt)).hexdigest()
        edge = {
            "schema": "guard-hook-edge-result.v2",
            "authority": "rust",
            "harness": _HARNESS,
            "event_name": "PreToolUse",
            "payload_kind": "inline",
            "requires_approval": True,
            "recording_only_response": False,
            "result": {
                "schema": "guard-pre-tool-result.v1",
                "version": 1,
                "authority": "rust",
                "reason": "HOL Guard requires review before this command can execute.",
                **copy.deepcopy(result),
            },
            "receipt": bound_receipt,
        }
        return with_review_evidence(edge, **kwargs)

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", review_raw_hook_native
    )
    store = GuardStore(tmp_path / "guard-home")
    update_guard_settings(
        store.guard_home, {"blocked_request_mode": blocked_request_mode, "approval_wait_timeout_seconds": 300}
    )
    store.upsert_runtime_state(
        session_id="native-review",
        daemon_host="127.0.0.1",
        daemon_port=4781,
        started_at="2026-09-05T00:00:00+00:00",
        last_heartbeat_at="2026-09-05T00:00:00+00:00",
    )
    return HookWorker(store=store), store


def _review(worker: HookWorker, tmp_path: Path, workspace: Path, wait: dict[str, object] | None) -> dict[str, object]:
    payload = _hook_payload(workspace)
    if wait is not None:
        payload.update(wait)
    return worker.review_http_payload(
        payload=payload,
        params={},
        default_harness=_HARNESS,
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=workspace,
    )


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "package.json").write_text('{"name": "fixture"}\n', encoding="utf-8")
    return workspace


def _snapshot(row: dict[str, Any]) -> dict[str, object] | None:
    for key in ("continuation_snapshot", "continuation_snapshot_json"):
        snapshot = validated_continuation_snapshot(row.get(key))
        if snapshot is not None:
            return snapshot
    return None


def _live_wait(timeout_seconds: int = 120) -> dict[str, object]:
    identity = current_process_identity()
    assert identity is not None
    return {CODEX_BROWSER_WAIT_PROCESS_KEY: identity, CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: timeout_seconds}


def _allow_once(store: GuardStore, request_id: str, workspace: Path) -> None:
    row = store.get_approval_request(request_id)
    assert row is not None
    contract = request_scope_contract(row)
    assert contract is not None
    apply_approval_resolution(
        store=store,
        request_id=request_id,
        action="allow",
        scope="artifact",
        workspace=str(workspace),
        reason="allow once",
        persist_policy=None,
        scope_contract_version=str(row["scope_contract_version"]),
        scope_contract_digest=str(row["scope_contract_digest"]),
    )


def _allow_from_cloud(store: GuardStore, request_id: str, workspace: Path) -> None:
    """Resolve the request the way an exact Cloud Review decision lands.

    The Cloud allow is stored as exact-cloud one-shot authority, apart from
    the local approvals an ordinary allow-once writes.
    """

    row = store.get_approval_request(request_id)
    assert row is not None
    apply_approval_resolution(
        store=store,
        request_id=request_id,
        action="allow",
        scope="artifact",
        workspace=str(workspace),
        reason="allow once from Cloud Review",
        persist_policy=False,
        scope_contract_version=str(row["scope_contract_version"]),
        scope_contract_digest=str(row["scope_contract_digest"]),
    )
    resolved = store.get_approval_request(request_id)
    assert resolved is not None
    created_at = str(resolved["resolved_at"])
    expires_at = (datetime.fromisoformat(created_at) + timedelta(hours=1)).isoformat()
    approval_id = store.record_local_once_approval(
        request_id=request_id,
        harness=_HARNESS,
        artifact_id=str(resolved["artifact_id"]),
        artifact_hash=str(resolved["artifact_hash"]),
        workspace=str(resolved["workspace"]),
        publisher=None,
        action="allow",
        created_at=created_at,
        expires_at=expires_at,
        authority_kind=EXACT_CLOUD_AUTHORITY_KIND,
    )
    assert approval_id is not None


def _bulk_allow_once(store: GuardStore, request_id: str, workspace: Path) -> None:
    update_approval_gate_settings(
        store.guard_home,
        {"enabled": True, "new_password": _GATE_PASSWORD, "confirm_password": _GATE_PASSWORD, "cooldown_seconds": 0},
    )
    result = bulk_allow_read_only_once(
        store=store, request_ids=[request_id], approval_gate_input=ApprovalGateInput(password=_GATE_PASSWORD)
    )
    assert result["resolved_count"] == 1, result


def _daemon_revalidates(worker: HookWorker, store: GuardStore, tmp_path: Path, request_id: str) -> bool:
    """Run the fresh policy check the daemon makes before releasing the hook."""

    request = store.get_approval_request(request_id)
    assert request is not None
    workspace = Path(str(request["workspace"]))
    authority = resolve_codex_live_allow_authority(
        store, request=request, request_id=request_id, now=str(request["resolved_at"])
    )
    return revalidate_codex_live_allow(
        request,
        {"hook_input": json.dumps(_hook_payload(workspace))},
        home_dir=tmp_path / "home",
        guard_home=store.guard_home,
        previous=store.get_request_resume(request_id),
        request_id=request_id,
        authority_resolved=authority is not None,
        reviewer=lambda hook_payload, review_workspace, claimed_hash, claimed_request_id: worker.review_http_payload(
            payload=dict(hook_payload),
            params={},
            default_harness=_HARNESS,
            home_dir=tmp_path / "home",
            guard_home=store.guard_home,
            workspace=review_workspace,
            claim_saved_approval=False,
            claimed_saved_allow_hash=claimed_hash,
            claimed_approval_request_id=claimed_request_id,
        ),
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


_FROZEN_CORRELATION = "gcr_00000000-0000-4000-8000-000000000001"


def _frozen_block(store: GuardStore, wait_deadline: str, binding: str) -> tuple[dict[str, object], ContinuationOffer]:
    retry_only = ContinuationOffer(
        correlation_id=_FROZEN_CORRELATION,
        harness="codex",
        capability="retry-only",
        original_hook_attached=False,
    )
    snapshot = {
        "capability": "suspended-response",
        "correlationId": _FROZEN_CORRELATION,
        "hookAttached": True,
        "opaqueTargetId": None,
        "waitDeadline": wait_deadline,
    }
    completed = "2026-10-29T03:15:15+02:00"
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "insert into guard_request_resumes (request_id, harness, strategy, status, created_at, updated_at, "
            "continuation_capability, continuation_action, continuation_status, continuation_completed_at, "
            "continuation_evidence_json, continuation_offer_hash) values "
            "('frozen-block', 'codex', 'manual-only', 'pending', ?, ?, 'suspended-response', 'block', "
            "'blocked_not_resumed', ?, ?, ?)",
            (completed, completed, completed, json.dumps([{"evidenceId": "evidence-frozen-block"}]), binding),
        )
    return {"continuation_snapshot": snapshot}, retry_only


@pytest.mark.parametrize("legacy_reply", [False, True], ids=["store-projection", "older-resident"])
def test_a_frozen_deadline_keeps_its_offset_when_the_block_is_replayed(
    tmp_path: Path, native_context_digest: Path, monkeypatch: pytest.MonkeyPatch, legacy_reply: bool
) -> None:
    deadline = "2026-10-29T03:15:00+02:00"
    store = GuardStore(tmp_path / "guard-home")
    recorded = ContinuationOffer(
        correlation_id=_FROZEN_CORRELATION,
        harness="codex",
        capability="suspended-response",
        original_hook_attached=True,
        wait_deadline=datetime.fromisoformat(deadline),
    )
    binding = offer_hash(recorded)
    request_row, retry_only = _frozen_block(store, deadline, binding)
    if legacy_reply:
        monkeypatch.setattr(
            store, "get_request_continuation_replay", lambda request_id, _: store.get_request_resume(request_id)
        )
    else:

        def unexpected_fallback(*_args: object) -> None:
            pytest.fail("The store must return the replay projection in its first reply.")

        monkeypatch.setattr(
            "codex_plugin_scanner.guard.continuation_runtime.native_runner_authority", unexpected_fallback
        )

    frozen, frozen_hash, replay = _stored_continuation_replay(
        store, "frozen-block", offer=retry_only, action="block", request_row=request_row
    )

    assert replay is not None
    assert frozen == recorded
    assert frozen_hash == binding
    assert replay.evidence_id == "evidence-frozen-block"


@pytest.mark.parametrize("deadline", ["not-a-time", "2026-10-29T03:15:00"])
def test_a_frozen_deadline_that_cannot_be_read_declines_the_replay(
    tmp_path: Path, native_context_digest: Path, deadline: str
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    request_row, retry_only = _frozen_block(store, deadline, "sha256:" + "0" * 64)

    selected, selected_hash, replay = _stored_continuation_replay(
        store, "frozen-block", offer=retry_only, action="block", request_row=request_row
    )
    assert selected == retry_only
    assert selected_hash == offer_hash(retry_only)
    assert replay is None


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

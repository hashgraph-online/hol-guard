"""Exact live-decision completion at the Codex daemon boundary."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.approval_once_eligibility import requires_local_once_approval
from codex_plugin_scanner.guard.approvals import apply_approval_resolution
from codex_plugin_scanner.guard.codex_live_decision import complete_codex_live_decision
from codex_plugin_scanner.guard.codex_resume import seed_request_resume_record
from codex_plugin_scanner.guard.live_process_identity import current_process_identity
from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.native_approval_resolution import ApprovalResolutionPlanUnavailableError
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError
from codex_plugin_scanner.guard.review_correlation import cloud_review_correlation_id
from codex_plugin_scanner.guard.store import GuardStore


def _seed_waiting_request(
    tmp_path: Path,
    *,
    request_id: str,
    store: GuardStore | None = None,
    artifact_id: str | None = None,
    artifact_hash: str | None = None,
    target_path: str | None = None,
) -> tuple[GuardStore, str]:
    store = store or GuardStore(tmp_path / "guard-home")
    observed = datetime.now(timezone.utc)
    now = observed.isoformat()
    artifact_id = artifact_id or f"codex:project:{request_id}"
    artifact_hash = artifact_hash or f"hash-{request_id}"
    workspace = "/workspace/project"
    target_path = target_path or f"{workspace}/.npmrc"
    process_identity = current_process_identity()
    assert process_identity is not None
    store.add_approval_request(
        GuardApprovalRequest(
            request_id=request_id,
            harness="codex",
            artifact_id=artifact_id,
            artifact_name="Codex tool action",
            artifact_type="file_read_request",
            artifact_hash=artifact_hash,
            publisher=None,
            policy_action="require-reapproval",
            recommended_scope="artifact",
            changed_fields=("file_read",),
            source_scope="project",
            config_path=f"{workspace}/.guard/config.toml",
            workspace=workspace,
            launch_target=f"Read {target_path}",
            review_command=f"hol-guard approvals approve {request_id}",
            approval_url=f"http://127.0.0.1:5474/requests/{request_id}",
            action_envelope_json={
                "action_type": "file_read",
                "target_paths": [target_path],
                "tool_name": "Read",
            },
            continuation_snapshot={
                "capability": "suspended-response",
                "correlationId": cloud_review_correlation_id(request_id),
                "hookAttached": True,
                "opaqueTargetId": None,
                "waitDeadline": (observed + timedelta(minutes=5)).isoformat(),
            },
        ),
        now,
    )
    session = store.upsert_guard_session(
        session_id=f"session-{request_id}",
        harness="codex",
        surface="harness-adapter",
        status="waiting_on_approval",
        client_name="codex-hook",
        client_title="Codex hook",
        client_version="1.0.0",
        workspace=workspace,
        capabilities=["approval-resolution"],
        now=now,
    )
    store.upsert_guard_operation(
        operation_id=f"operation-{request_id}",
        session_id=str(session["session_id"]),
        harness="codex",
        operation_type="tool_call",
        status="waiting_on_approval",
        approval_request_ids=[request_id],
        resume_token=None,
        metadata={
            "codex_browser_wait_deadline_at": (observed + timedelta(minutes=5)).isoformat(),
            "codex_browser_wait_process": process_identity,
            "codex_hook_waits_for_browser_approval": True,
            "hook_event_name": "PreToolUse",
            "workspace": workspace,
        },
        now=now,
    )
    assert seed_request_resume_record(store, request_id=request_id, now=now) is not None
    return store, now


def _seed_resolved_request(
    tmp_path: Path,
    *,
    request_id: str,
    action: str,
    with_exact_allow: bool,
) -> tuple[GuardStore, str]:
    store, now = _seed_waiting_request(tmp_path, request_id=request_id)
    assert store.resolve_one_request_only(
        request_id,
        resolution_action=action,
        resolution_scope="artifact",
        reason="review decision",
        resolved_at=now,
    )
    if with_exact_allow:
        assert store.record_local_once_approval(
            request_id=request_id,
            harness="codex",
            artifact_id=f"codex:project:{request_id}",
            artifact_hash=f"hash-{request_id}",
            workspace="/workspace/project",
            publisher=None,
            action="allow",
            created_at=now,
            expires_at=(datetime.fromisoformat(now) + timedelta(minutes=5)).isoformat(),
        )
    return store, now


@pytest.mark.parametrize("persist_policy", [None, True])
def test_local_file_read_approval_records_exact_continuation_authority(
    tmp_path: Path, persist_policy: bool | None
) -> None:
    request_id = "request-live-local-read"
    store, now = _seed_waiting_request(tmp_path, request_id=request_id)

    apply_approval_resolution(
        store=store,
        request_id=request_id,
        action="allow",
        scope="artifact",
        workspace="/workspace/project",
        reason="reviewed file read",
        now=now,
        persist_policy=persist_policy,
    )

    result = complete_codex_live_decision(store, request_id=request_id, now=now, fresh_allow_authorized=True)
    assert result["completed"] is True
    assert result["action"] == "allow"


@pytest.mark.parametrize(
    "change",
    [
        {"harness": "pi"},
        {"artifact_type": "package_request"},
        {"artifact_id": "codex:project:package-request:test"},
        {"continuation_snapshot": None},
        {"continuation_snapshot": {"capability": "suspended-response", "hookAttached": True}},
    ],
)
def test_live_hook_authority_eligibility_does_not_expand_to_unbound_requests(
    tmp_path: Path, change: dict[str, object]
) -> None:
    store, _ = _seed_waiting_request(tmp_path, request_id="request-live-ineligible")
    request = store.get_approval_request("request-live-ineligible")
    assert request is not None
    assert requires_local_once_approval(request)
    assert not requires_local_once_approval({**request, **change})


def test_snapshot_authority_outage_cannot_downgrade_a_live_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, now = _seed_waiting_request(tmp_path, request_id="live-unavailable")
    before = store.get_approval_request("live-unavailable")
    assert before is not None

    def unavailable(kind: str, *_args: object, **kwargs: object) -> None:
        assert kind == "continuation_validate_snapshot"
        assert kwargs["guard_home"] == store.guard_home
        raise NativeRunnerAuthorityError("unavailable")

    monkeypatch.setattr("codex_plugin_scanner.guard.continuation_snapshot.native_runner_authority", unavailable)
    with pytest.raises(ApprovalResolutionPlanUnavailableError) as refused:
        apply_approval_resolution(
            store=store,
            request_id="live-unavailable",
            action="allow",
            scope="artifact",
            workspace="/workspace/project",
            reason="reviewed file read",
            now=now,
            persist_policy=True,
        )
    assert isinstance(refused.value.__cause__, NativeRunnerAuthorityError)
    assert store.get_approval_request("live-unavailable") == before


def test_allow_consumes_exact_authority_and_records_terminal_continuation(tmp_path: Path) -> None:
    request_id = "request-live-allow"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=True,
    )

    result = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=now,
        fresh_allow_authorized=True,
    )

    assert result["completed"] is True
    assert result["action"] == "allow"
    assert (
        store.peek_local_once_approval(
            harness="codex",
            artifact_id=f"codex:project:{request_id}",
            artifact_hash=f"hash-{request_id}",
            workspace="/workspace/project",
            publisher=None,
            now=now,
        )
        is None
    )
    resume = store.get_request_resume(request_id)
    assert resume is not None
    assert resume["status"] == "sent"


def test_allow_completes_after_inline_wait_but_before_outer_deadline(tmp_path: Path) -> None:
    request_id = "request-live-delayed-allow"
    store, observed_at = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=True,
    )
    completed_at = (datetime.fromisoformat(observed_at) + timedelta(seconds=3)).isoformat()

    result = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=completed_at,
        fresh_allow_authorized=True,
    )

    assert result["completed"] is True
    assert result["action"] == "allow"


def test_allow_without_fresh_policy_revalidation_stays_closed(tmp_path: Path) -> None:
    request_id = "request-live-missing"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=False,
    )

    result = complete_codex_live_decision(store, request_id=request_id, now=now)

    assert result == {"completed": False, "error": "fresh_policy_revalidation_failed"}
    resume = store.get_request_resume(request_id)
    assert resume is not None
    assert resume["status"] == "pending"


def test_allow_fails_when_fresh_review_has_no_exact_authority(tmp_path: Path) -> None:
    request_id = "request-live-fresh-consumed"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=False,
    )

    result = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=now,
        fresh_allow_authorized=True,
    )

    assert result == {"completed": False, "error": "exact_approval_authority_missing"}
    resume = store.get_request_resume(request_id)
    assert resume is not None
    assert resume["status"] == "pending"


def test_allow_replay_still_requires_fresh_policy_revalidation(tmp_path: Path) -> None:
    request_id = "request-live-replay"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=True,
    )
    first = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=now,
        fresh_allow_authorized=True,
    )
    assert first["completed"] is True

    rejected = complete_codex_live_decision(store, request_id=request_id, now=now)
    replayed = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=now,
        fresh_allow_authorized=True,
    )

    assert rejected == {"completed": False, "error": "fresh_policy_revalidation_failed"}
    assert replayed["completed"] is True
    assert replayed["replayed"] is True


def test_allow_claim_rolls_back_when_continuation_finalization_fails(tmp_path: Path) -> None:
    request_id = "request-live-atomic-allow"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="allow",
        with_exact_allow=True,
    )
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            """
            create trigger fail_continuation_effect_insert
            before insert on guard_continuation_effects
            begin
              select raise(abort, 'injected finalization failure');
            end
            """
        )

    with pytest.raises(sqlite3.IntegrityError, match="injected finalization failure"):
        complete_codex_live_decision(
            store,
            request_id=request_id,
            now=now,
            fresh_allow_authorized=True,
        )

    assert (
        store.peek_local_once_approval(
            harness="codex",
            artifact_id=f"codex:project:{request_id}",
            artifact_hash=f"hash-{request_id}",
            workspace="/workspace/project",
            publisher=None,
            now=now,
        )
        is not None
    )
    with sqlite3.connect(store.path) as connection:
        connection.execute("drop trigger fail_continuation_effect_insert")

    result = complete_codex_live_decision(
        store,
        request_id=request_id,
        now=now,
        fresh_allow_authorized=True,
    )

    assert result["completed"] is True
    assert (
        store.peek_local_once_approval(
            harness="codex",
            artifact_id=f"codex:project:{request_id}",
            artifact_hash=f"hash-{request_id}",
            workspace="/workspace/project",
            publisher=None,
            now=now,
        )
        is None
    )


def test_block_records_terminal_continuation_without_allow_authority(tmp_path: Path) -> None:
    request_id = "request-live-block"
    store, now = _seed_resolved_request(
        tmp_path,
        request_id=request_id,
        action="block",
        with_exact_allow=False,
    )

    result = complete_codex_live_decision(store, request_id=request_id, now=now)

    assert result["completed"] is True
    assert result["action"] == "block"
    resume = store.get_request_resume(request_id)
    assert resume is not None
    assert resume["status"] == "skipped"

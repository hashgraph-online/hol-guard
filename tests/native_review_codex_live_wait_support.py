"""Helpers for the live Codex approval tests."""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard.approval_gate import ApprovalGateInput
from codex_plugin_scanner.guard.approval_gate import update_settings as update_approval_gate_settings
from codex_plugin_scanner.guard.approval_scope_support import request_scope_contract
from codex_plugin_scanner.guard.approvals import apply_approval_resolution, bulk_allow_read_only_once
from codex_plugin_scanner.guard.codex_live_decision import resolve_codex_live_allow_authority
from codex_plugin_scanner.guard.continuation_snapshot import validated_continuation_snapshot
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.live_process_identity import (
    CODEX_BROWSER_WAIT_PROCESS_KEY,
    CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY,
    current_process_identity,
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

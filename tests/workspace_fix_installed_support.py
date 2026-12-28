"""Installed current/prior workspace verification and recovery parity."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def assert_installed_workspace_fix_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selected_identity: Callable[[str], object]
) -> None:
    from collections.abc import Mapping
    from typing import Any

    from codex_plugin_scanner.guard import native_runner_authority as runner
    from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
    from tests.workspace_fix_support import (
        KEYS,
        T0,
        assert_current_verification_after_large_history,
        assert_current_verification_after_recovered_schema,
        assert_current_verification_refusal,
        assess,
        finding,
        seed_applied_verification_proposal,
        seeded_store,
    )

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = selected_identity(kind)
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert Path(fixes.__file__).resolve().is_relative_to(package)
    with ZipFile(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]) as archive:
        assert Path(fixes.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/workspace_assessment_fix_proposals.py"
        )
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (fixes._VERIFY_STORE_FEATURE in status.capabilities.features) == (kind == "current")
    assert fixes._native_verification_available() == (kind == "current")

    root = tmp_path / "worktree"
    root.mkdir()
    store = seeded_store(tmp_path, root)
    source_run = assess(store, snapshot="before", at=T0 + 100, findings=[finding()])
    proposal_id = seed_applied_verification_proposal(store, source_run)

    store_calls: list[str] = []
    authority_calls: list[str] = []
    real_store = store._native_store_call
    real_authority = runner.native_runner_authority

    def observe_store(method: str, args: Mapping[str, object], **kwargs: Any) -> Any:
        store_calls.append(method)
        return real_store(method, args, **kwargs)

    def observe_authority(operation: str, args: Mapping[str, Any], **kwargs: Any) -> Any:
        authority_calls.append(operation)
        return real_authority(operation, args, **kwargs)

    def verify(now: int, state: str, run_id: str | None) -> None:
        store_calls.clear()
        authority_calls.clear()
        with monkeypatch.context() as patches:
            patches.setattr(store, "_native_store_call", observe_store)
            patches.setattr(runner, "native_runner_authority", observe_authority)
            fixes.verify_proposals(store, KEYS, now_ms=now)
        if kind == "current":
            assert store_calls == ["workspace_fix_verification_pending", "verify_workspace_fix_proposals"]
            assert authority_calls == []
        else:
            assert store_calls == [
                "latest_workspace_assessment_run",
                "list_workspace_fix_proposals_to_verify",
                "settle_workspace_fix_proposals",
            ]
            assert authority_calls == ["workspace_fix_verify"]
        [listed] = fixes.list_proposals(store, KEYS, now_ms=now)
        assert listed["proposal_id"] == proposal_id and listed["state"] == state
        assert listed["verification_run_id"] == run_id
        assert listed["verified_at_ms"] == (now if run_id is not None else None)
        assert listed["diff"] is None

    assess(
        store,
        snapshot="partial",
        at=T0 + 400,
        findings=[],
        coverage={"detectors": {"supply_chain": "incomplete"}, "reasons": ["supply_chain_incomplete"]},
    )
    verify(T0 + 500, "applied", None)
    still = assess(store, snapshot="still", at=T0 + 600, findings=[finding()])
    verify(T0 + 700, "still_present", still)
    fixed = assess(store, snapshot="fixed", at=T0 + 800, findings=[])
    verify(T0 + 900, "verified_fixed", fixed)
    store_calls.clear()
    authority_calls.clear()
    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", observe_store)
        patches.setattr(runner, "native_runner_authority", observe_authority)
        fixes.verify_proposals(store, KEYS, now_ms=T0 + 1_000)
    assert authority_calls == []
    if kind == "current":
        assert store_calls == ["workspace_fix_verification_pending", "latest_workspace_assessment_run"]
    else:
        assert store_calls == ["latest_workspace_assessment_run", "list_workspace_fix_proposals_to_verify"]
    if kind == "current":
        # Use the installed current feature, without a skip or a legacy
        # path. Two separate stores leave the original parity test untouched.
        for cause in ("comparison-budget", "malformed-run"):
            fixture = tmp_path / cause
            fixture_root = fixture / "worktree"
            fixture_root.mkdir(parents=True)
            refused_store = seeded_store(fixture, fixture_root)
            before = assess(refused_store, snapshot="before", at=T0 + 100, findings=[finding()])
            refused_id = seed_applied_verification_proposal(refused_store, before)
            assess(refused_store, snapshot="after", at=T0 + 400, findings=[])
            assert_current_verification_refusal(
                refused_store, refused_id, cause=cause, now_ms=T0 + 500, monkeypatch=monkeypatch
            )
        fixture = tmp_path / "long-history"
        fixture_root = fixture / "worktree"
        fixture_root.mkdir(parents=True)
        history_store = seeded_store(fixture, fixture_root)
        before = assess(history_store, snapshot="before", at=T0 + 100, findings=[finding()])
        history_id = seed_applied_verification_proposal(history_store, before)
        assess(history_store, snapshot="after", at=T0 + 400, findings=[])
        assert_current_verification_after_large_history(history_store, history_id, now_ms=T0 + 500)
        fixture = tmp_path / "older-recovery"
        fixture_root = fixture / "worktree"
        fixture_root.mkdir(parents=True)
        assert_current_verification_after_recovered_schema(
            seeded_store(fixture, fixture_root), now_ms=T0 + 500, monkeypatch=monkeypatch
        )
    _assert_installed_newer_proposal_budget(tmp_path / "newer-budget", monkeypatch, kind)
    assert selected_identity(kind) == selected


def _assert_installed_newer_proposal_budget(
    fixture: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """The current bounded transaction agrees with the installed prior verifier."""
    import json
    from collections.abc import Mapping
    from typing import Any

    from codex_plugin_scanner.guard import native_runner_authority as runner
    from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
    from tests.workspace_fix_support import (
        KEYS,
        T0,
        assess,
        finding,
        seed_applied_verification_proposal,
        seeded_store,
    )

    root = fixture / "worktree"
    root.mkdir(parents=True)
    store = seeded_store(fixture, root)
    source = assess(store, snapshot="before", at=T0 + 100, findings=[finding()])
    older = seed_applied_verification_proposal(store, source)
    newest = assess(store, snapshot="after", at=T0 + 400, findings=[])
    with store._connect() as connection:
        (started,) = connection.execute(
            "select started_at_ms from workspace_assessment_runs where run_id = ?", (newest,)
        ).fetchone()
        assert isinstance(started, int)
        # Copy only synthetic fixture proposals. Both equal and later apply
        # times must keep waiting for a run that began after their application.
        connection.execute(
            """WITH RECURSIVE ids(i) AS (
                SELECT 0 UNION ALL SELECT i+1 FROM ids WHERE i < 599
            )
            INSERT INTO workspace_fix_proposals (
                proposal_id, codebase_key, worktree_key, finding_id, ecosystem, package_name, fix_version,
                advisory_ids_json, rule_ids_json, source_run_id, snapshot_digest, manifest_path,
                base_sha256, new_sha256, edits_json, diff_text, state, created_at_ms, updated_at_ms,
                applied_at_ms, verified_at_ms, verification_run_id
            )
            SELECT printf('future-%05d', i), codebase_key, worktree_key, finding_id, ecosystem,
                package_name, fix_version, advisory_ids_json, rule_ids_json, source_run_id,
                snapshot_digest, manifest_path, base_sha256, new_sha256, edits_json, diff_text,
                'applied', created_at_ms, ?2 + i % 2, ?2 + i % 2, null, null
            FROM workspace_fix_proposals, ids WHERE proposal_id = ?1""",
            (older, started),
        )
        connection.execute(
            "update workspace_assessment_runs set findings_json = ? where run_id = ?",
            (json.dumps([{"ecosystem": "npm", "package_name": "unrelated"}] * 500), newest),
        )
        assert connection.execute("select count(*) from workspace_fix_proposals").fetchone()[0] == 601

    real_store = store._native_store_call
    real_authority = runner.native_runner_authority
    store_calls: list[str] = []
    authority_calls: list[str] = []

    def observe_store(method: str, args: Mapping[str, object], **kwargs: Any) -> Any:
        store_calls.append(method)
        return real_store(method, args, **kwargs)

    def observe_authority(operation: str, args: Mapping[str, Any], **kwargs: Any) -> Any:
        authority_calls.append(operation)
        return real_authority(operation, args, **kwargs)

    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", observe_store)
        patches.setattr(runner, "native_runner_authority", observe_authority)
        fixes.verify_proposals(store, KEYS, now_ms=T0 + 500)
    if kind == "current":
        assert store_calls == ["workspace_fix_verification_pending", "verify_workspace_fix_proposals"]
        assert authority_calls == []
    else:
        assert store_calls[0] == "latest_workspace_assessment_run"
        assert set(store_calls[1:-1]) == {"list_workspace_fix_proposals_to_verify"}
        assert store_calls[-1] == "settle_workspace_fix_proposals"
        assert authority_calls == ["workspace_fix_verify"]

    with store._connect() as connection:
        row = connection.execute(
            "select state, verification_run_id from workspace_fix_proposals where proposal_id = ?", (older,)
        ).fetchone()
        assert tuple(row) == ("verified_fixed", newest)
        assert connection.execute(
            """select count(*) from workspace_fix_proposals where proposal_id like 'future-%'
               and state = 'applied' and verification_run_id is null and verified_at_ms is null"""
        ).fetchone()[0] == 600

"""Real current/prior receipt-summary read and selected runtime parity."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.guard import native_guard_store, store_review_event_outbox_schema
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.review_event_integrity import review_event_payload_digest
from codex_plugin_scanner.guard.review_event_wake import review_event_wake_signal
from codex_plugin_scanner.guard.runtime import workspace_assessment_sync as sync
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.workspace_assessment_store import WorktreeKeys
from tests.guard_review_event_outbox_test_support import _request
from tests.test_guard_workspace_assessment_sync import NOW, ROOT, assessed, digest, finding
from tests.workspace_fix_support import admit_worktree


def _leave_trigger_event_unsealed(store: GuardStore, request_id: str, index: int) -> tuple[int, str, int]:
    # Use the real approval trigger in a synthetic store, immediately before
    # the summary request. GuardStore._connect would finalize it on exit.
    with closing(sqlite3.connect(store.path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        changed = connection.execute(
            "update approval_requests set last_seen_at = ? where request_id = ?",
            (f"2026-12-24T12:00:0{index + 1}Z", request_id),
        )
        assert changed.rowcount == 1
        rows = connection.execute(
            "select stream_sequence, event_id from guard_review_outbox_events "
            "where local_request_id = ? and payload_hash = ''",
            (request_id,),
        ).fetchall()
        assert len(rows) == 1
        generation = connection.execute(
            "select generation from guard_review_outbox_wake_state where singleton = 1"
        ).fetchone()
        assert generation is not None
        return int(rows[0]["stream_sequence"]), str(rows[0]["event_id"]), int(generation[0])


def _sealed_generation(store: GuardStore, pending: tuple[int, str, int]) -> int:
    sequence, event_id, generation = pending
    with closing(sqlite3.connect(store.path)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "select * from guard_review_outbox_events where stream_sequence = ?", (sequence,)
        ).fetchone()
        assert row is not None and row["event_id"] == event_id
        assert row["payload_hash"] == review_event_payload_digest(
            str(row["payload_json"]),
            oauth_source=row["oauth_source"],
            oauth_subject_hash=row["oauth_subject_hash"],
            workspace_id=row["workspace_id"],
            machine_id=row["machine_id"],
            machine_installation_id=row["machine_installation_id"],
        )
        final = connection.execute(
            "select generation from guard_review_outbox_wake_state where singleton = 1"
        ).fetchone()
        assert final is not None and int(final[0]) == generation + 1
        return int(final[0])


def assert_installed_assessment_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, selected: tuple[Path, str, str]
) -> None:
    wheel = Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]).resolve(strict=True)
    with ZipFile(wheel) as archive:
        assert Path(sync.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/runtime/workspace_assessment_sync.py"
        )
        assert Path(native_guard_store.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_guard_store.py"
        )
    store = GuardStore(tmp_path / "assessment-home", allow_system_keyring=False)
    assessed(store, findings=[finding(1), {**finding(2), "source_kind": "agent_inventory", "path": ROOT + "/runtime"}])
    other = WorktreeKeys(digest("other-codebase"), digest("other-worktree"))
    admit_worktree(store, other, root=ROOT + "-other", now_ms=2_000_000_000)
    status = native_runtime_status()
    assert status.capabilities is not None
    current = kind == "current"
    assert (native_guard_store.WORKSPACE_ASSESSMENT_SUMMARY_FEATURE in status.capabilities.features) is current
    request_id = "assessment-summary-outbox"
    if current:
        store.add_approval_request(_request(request_id), NOW)
    wake = review_event_wake_signal(store.path)
    actual_notify = store_review_event_outbox_schema.notify_review_event_wake
    summary_wakes: list[tuple[str, int, int]] = []
    notifications: list[int] = []

    def observe_notify(database_path: Path, generation: int | None) -> None:
        actual_notify(database_path, generation)
        if database_path == store.path and generation is not None:
            notifications.append(generation)

    actual_store = native_guard_store._resident_request
    actual_runner = sync.native_runner_authority
    requests: list[str] = []
    runs: list[str] = []

    def observe_store(**kwargs):
        status = kwargs["status"]
        assert status.identity is not None
        assert status.identity.path.resolve() == selected[0] and status.identity.sha256 == selected[1]
        assert status.capabilities is not None and status.capabilities.build_sha == selected[2]
        method = kwargs["request"]["method"]
        requests.append(method)
        if not current or method != "workspace_assessment_summary":
            return actual_store(**kwargs)
        wake_before = wake.generation()
        pending = _leave_trigger_event_unsealed(store, request_id, len(summary_wakes))
        reply = actual_store(**kwargs)
        assert isinstance(reply, dict) and reply["status"] == "ok"
        generation = _sealed_generation(store, pending)
        assert reply["outbox_generation"] == generation
        summary_wakes.append((reply["payload"]["kind"], generation, wake_before))
        return reply

    def observe_runner(kind, args, guard_home=None, **kwargs):
        status = native_runtime_status()
        assert status.identity is not None
        assert status.identity.path.resolve() == selected[0] and status.identity.sha256 == selected[1]
        runs.append(kind)
        return actual_runner(kind, args, guard_home, **kwargs)

    monkeypatch.setattr(store_review_event_outbox_schema, "notify_review_event_wake", observe_notify)
    monkeypatch.setattr(native_guard_store, "_resident_request", observe_store)
    monkeypatch.setattr(sync, "native_runner_authority", observe_runner)
    built = sync.build_workspace_assessment_sync(store, now=NOW)
    assert built is not None and len(built.payload["worktrees"]) == 2
    assert not store.workspace_assessment_delivery()
    old_store_call = store._native_store_call
    if current:
        assert len(summary_wakes) == 1
        result_kind, generation, wake_before = summary_wakes[0]
        assert result_kind == "summary"
        assert generation in notifications and wake.generation() == wake_before + 1
        assert requests.count("workspace_assessment_summary") == 1
        assert "list_latest_assessed_workspace_runs" not in requests
        assert "list_workspace_assessment_runs" not in requests
        assert "workspace_assessment_build" not in runs

        def legacy(method, args, **kwargs):
            if method == "workspace_assessment_summary":
                return {"kind": "legacy_projection_required"}
            return old_store_call(method, args, **kwargs)

        monkeypatch.setattr(store, "_native_store_call", legacy)
        requests.clear()
        runs.clear()
        old = sync.build_workspace_assessment_sync(store, now=NOW)
        assert built == old
    assert "workspace_assessment_summary" not in requests
    assert requests.count("list_latest_assessed_workspace_runs") == 1
    assert requests.count("list_workspace_assessment_runs") == 2
    assert runs.count("workspace_assessment_build") == 1
    assert not store.workspace_assessment_delivery()

    if current:
        # A previously accepted JSON leaf outside the exact native projection
        # domain must actually take the old reads, not be silently discarded.
        monkeypatch.setattr(store, "_native_store_call", old_store_call)
        with store._connect() as connection:
            connection.execute(
                "update workspace_assessment_runs set coverage_json = json_set(coverage_json, '$.legacy_float', 1.5)"
            )
        requests.clear()
        runs.clear()
        notifications.clear()
        legacy_stored = sync.build_workspace_assessment_sync(store, now=NOW)
        assert legacy_stored == built
        assert len(summary_wakes) == 2
        result_kind, generation, wake_before = summary_wakes[-1]
        assert result_kind == "legacy_projection_required"
        assert generation in notifications and wake.generation() == wake_before + 1
        assert requests.count("workspace_assessment_summary") == 1
        assert requests.count("list_latest_assessed_workspace_runs") == 1
        assert requests.count("list_workspace_assessment_runs") == 2
        assert runs.count("workspace_assessment_build") == 1

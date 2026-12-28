"""Real current/prior receipt-summary read and selected runtime parity."""

from __future__ import annotations

import os
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.guard import native_guard_store
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.runtime import workspace_assessment_sync as sync
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.workspace_assessment_store import WorktreeKeys
from tests.test_guard_workspace_assessment_sync import NOW, ROOT, assessed, digest, finding
from tests.workspace_fix_support import admit_worktree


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
    actual_store = native_guard_store._resident_request
    actual_runner = sync.native_runner_authority
    requests: list[str] = []
    runs: list[str] = []

    def observe_store(**kwargs):
        status = kwargs["status"]
        assert status.identity is not None
        assert status.identity.path.resolve() == selected[0] and status.identity.sha256 == selected[1]
        assert status.capabilities is not None and status.capabilities.build_sha == selected[2]
        requests.append(kwargs["request"]["method"])
        return actual_store(**kwargs)

    def observe_runner(kind, args, guard_home=None, **kwargs):
        status = native_runtime_status()
        assert status.identity is not None
        assert status.identity.path.resolve() == selected[0] and status.identity.sha256 == selected[1]
        runs.append(kind)
        return actual_runner(kind, args, guard_home, **kwargs)

    monkeypatch.setattr(native_guard_store, "_resident_request", observe_store)
    monkeypatch.setattr(sync, "native_runner_authority", observe_runner)
    built = sync.build_workspace_assessment_sync(store, now=NOW)
    assert built is not None and len(built.payload["worktrees"]) == 2
    assert not store.workspace_assessment_delivery()
    old_store_call = store._native_store_call
    if current:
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
        legacy_stored = sync.build_workspace_assessment_sync(store, now=NOW)
        assert legacy_stored == built
        assert requests.count("workspace_assessment_summary") == 1
        assert requests.count("list_latest_assessed_workspace_runs") == 1
        assert requests.count("list_workspace_assessment_runs") == 2
        assert runs.count("workspace_assessment_build") == 1

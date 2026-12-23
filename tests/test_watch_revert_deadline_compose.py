"""Offline Watch proof must reflect all selected policy configuration sources."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_effective as client
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from tests.test_native_policy_effective import _PUBLISHED, _install, _status


def test_only_watched_harnesses_keep_the_composed_deadlines(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (tmp_path / "config.toml").write_text(
        "watch_auto_revert_hours = 1\n"
        "[harness_postures]\ncodex = 'watch'\ncursor = 'protected'\n"
        "[harness_watch_entered_at]\ncodex = '2026-09-30T23:30:00Z'\ncursor = '2026-10-01T00:00:00Z'\n"
    )
    (workspace / ".hol-guard.toml").write_text("[harness_postures]\ncursor = 'watch'\n")
    result = client.compose_native_workspace_publication(tmp_path, (workspace,), observed={})
    assert result is not None
    assert result[0]["harness_postures"] == {"codex": "watch", "cursor": "protected"}
    assert result[3].watch_ends == (None, {"codex": 1_790_814_600_000_000})


def test_unbounded_watch_is_distinct_from_missing_settings(monkeypatch, tmp_path: Path) -> None:
    features = (client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_PUBLICATION_FEATURE)
    settings = {"structured_output": None, "watch_ends": None}
    reply = {**_PUBLISHED, "views": {**_PUBLISHED["views"], "publication_settings": settings}}
    _install(monkeypatch, reply, status=_status(features=features))
    with pytest.raises(NativePolicySnapshotError, match=client._INVALID):
        client.compose_native_workspace_publication(tmp_path, (), observed={})

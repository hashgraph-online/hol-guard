"""Client contract for policy publication using the bound MCP store."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard import native_policy_effective as client
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_native_policy_effective import _PUBLISHED, _install, _status


def test_workspace_publication_reads_observed_mcp_from_the_bound_store(monkeypatch, tmp_path: Path) -> None:
    features = (client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE)
    reply = {
        **_PUBLISHED,
        "views": {
            **_PUBLISHED["views"],
            "publication_settings": {
                "structured_output": None,
                "watch_ends": {"protection_posture": None, "harnesses": {}},
            },
        },
    }
    seen = _install(monkeypatch, reply, status=_status(features=features))
    store = cast("GuardStore", SimpleNamespace(guard_home=tmp_path, path=tmp_path / "guard.db"))
    publisher = NativePolicySnapshotPublisher(store=store)
    try:
        assert publisher._compiled_effective_policy() == ({"default_action": "warn"}, None)
    finally:
        publisher.close()
    assert len(seen) == 1
    assert "observed" not in seen[0]
    assert seen[0]["workspace_publication"] == {
        "guard_home": str(tmp_path),
        "workspaces": [],
        "read_mcp_store": True,
    }


def test_workspace_mcp_publication_defers_only_for_store_schema_setup(monkeypatch, tmp_path: Path) -> None:
    features = (client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE)
    _install(
        monkeypatch,
        {"ok": False, "error": "native_policy_snapshot_mcp_store_schema_required"},
        status=_status(features=features),
    )
    assert client.compose_native_workspace_publication(tmp_path, (), observed=None) is None

    error = "native_policy_snapshot_policy_unavailable"
    _install(monkeypatch, {"ok": False, "error": error}, status=_status(features=features))
    with pytest.raises(NativePolicySnapshotError, match=error):
        client.compose_native_workspace_publication(tmp_path, (), observed=None)

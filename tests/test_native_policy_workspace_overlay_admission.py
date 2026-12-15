"""Native overlay readiness plans applied to live publisher state."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_workspace_readiness as readiness
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.parametrize(
    ("second_reply", "ancestor_becomes_pending", "covered"),
    [
        ({"readiness": "directory_only", "reuse_with": ["settled_ancestor"]}, True, False),
        ({"readiness": "directory_only"}, False, True),
        ({}, False, False),
        ({"readiness": None}, False, False),
        ({"readiness": "directory_only", "reuse_with": ["unknown"]}, False, False),
    ],
)
def test_overlay_plan_uses_the_publisher_state_after_each_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    second_reply: dict[str, object],
    ancestor_becomes_pending: bool,
    covered: bool,
) -> None:
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    ancestor = publisher._resolved_workspace(tmp_path / "project")
    workspace = ancestor / "nested"
    with publisher._condition:
        publisher._acked = True
        publisher._snapshot = {"generation": 1}
        publisher._workspace_paths.add(ancestor)
        publisher._pending_workspace_paths.add(ancestor)
        epoch = publisher._epoch

    probes: list[str] = []

    def resident_request(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict)
        probes.append(str(request["workspace"]))
        with publisher._condition:
            if len(probes) == 1:
                publisher._pending_workspace_paths.remove(ancestor)
                return {
                    "request_id": request["request_id"],
                    "readiness": "directory_only",
                    "reuse_with": ["settled_ancestor"],
                }
            if ancestor_becomes_pending:
                publisher._pending_workspace_paths.add(ancestor)
        return {"request_id": request["request_id"], **second_reply}

    monkeypatch.setattr(readiness, "ensure_resident_prerequisite", lambda *_a, **_k: True)
    monkeypatch.setattr(readiness, "native_runtime_status", lambda **_kwargs: object())
    monkeypatch.setattr(readiness, "_resident_request", resident_request)
    try:
        assert publisher.register_workspace(workspace)
        with publisher._condition:
            assert workspace in publisher._deferred_workspace_paths
        assert publisher.workspace_admissible_without_overlay(workspace) is covered
        with publisher._condition:
            assert (workspace in publisher._deferred_workspace_paths) is covered
            assert workspace in publisher._pending_workspace_paths
            assert publisher._acked
            assert publisher._epoch == epoch
            assert publisher._renewal_after_generation == (None if covered else 1)
        assert probes == [str(workspace), str(workspace)]
        assert publisher._publish_event.is_set() is not covered
    finally:
        publisher.close()

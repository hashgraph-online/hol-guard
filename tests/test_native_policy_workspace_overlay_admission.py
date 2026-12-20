"""Native overlay readiness plans applied to live publisher state."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_workspace_readiness as readiness
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.parametrize(
    ("second_reply", "ancestor_becomes_pending", "bound_legacy_answer", "covered"),
    [
        ({"readiness": "directory_only", "reuse_with": ["settled_ancestor"]}, True, True, False),
        ({"readiness": "directory_only"}, False, True, True),
        ({"readiness": "directory_only"}, False, False, False),
        ({}, False, True, False),
        ({"readiness": None}, False, True, False),
        ({"readiness": "directory_only", "reuse_with": ["unknown"]}, False, True, False),
    ],
)
def test_overlay_plan_uses_the_publisher_state_after_each_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    second_reply: dict[str, object],
    ancestor_becomes_pending: bool,
    bound_legacy_answer: bool,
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
    legacy_calls: list[dict[str, object]] = []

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

    def legacy_overlay_plan(
        feature: str, command: str, request: dict[str, object], **options: object
    ) -> dict[str, object]:
        assert feature == "native-hook-workspace-overlay-plan-v1"
        assert command == "hook-workspace-overlay-plan"
        assert request["readiness"] == "directory_only"
        assert options["allow_bundled_helper"] is True
        assert isinstance(options["deadline"], float)
        legacy_calls.append(request)
        return {
            "schema": "guard-hook-workspace-overlay-readiness-result.v1",
            "status": "ok",
            "request_id": request["request_id"] if bound_legacy_answer else "wrong-request",
            "reuse_with": ["settled_ancestor"],
        }

    monkeypatch.setattr(readiness, "runtime_answer", legacy_overlay_plan)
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
        assert len(legacy_calls) == (
            "reuse_with" not in second_reply and isinstance(second_reply.get("readiness"), str)
        )
        assert publisher._publish_event.is_set() is not covered
    finally:
        publisher.close()

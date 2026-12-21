"""Native overlay readiness plans applied to live publisher state."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_workspace_readiness as readiness
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore

from .test_native_policy_workspace_pending_readiness import _binding_reply


@pytest.mark.parametrize("widen", [True, False])
def test_earlier_binding_translation_cannot_add_snapshot_coverage(tmp_path, monkeypatch, widen):
    workspace = tmp_path / "candidate"
    old = _binding_reply(workspace, snapshot=False)
    del old["registration"]
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    monkeypatch.setattr(readiness, "ensure_resident_prerequisite", lambda *_a, **_k: True)
    monkeypatch.setattr(readiness, "native_runtime_status", lambda **_kwargs: object())
    monkeypatch.setattr(
        readiness, "_resident_request", lambda **kw: {"request_id": kw["request"]["request_id"], "binding": old}
    )
    monkeypatch.setattr(
        readiness, "_legacy_overlay_plan", lambda *_a: {"binding": _binding_reply(workspace, snapshot=widen)}
    )
    try:
        observed = readiness._workspace_overlay_readiness(publisher, workspace, None)
        if widen:
            assert observed is False
        else:
            assert isinstance(observed, readiness._OverlayBinding)
            assert observed.registration == "defer_and_retain"
    finally:
        publisher.close()


@pytest.mark.parametrize(
    ("second_reply", "ancestor_becomes_pending", "bound_legacy_answer", "covered"),
    [
        ({"readiness": "directory_only", "reuse_with": ["settled_ancestor"]}, True, True, False),
        ({"readiness": "directory_only"}, False, True, True),
        ({"readiness": "directory_only"}, False, False, False),
        ({}, False, True, False),
        ({"request_id": "another-probe"}, False, True, False),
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
                    "binding": _binding_reply(workspace, snapshot=False),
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
        if feature == "native-hook-workspace-ack-match-v1":
            assert request["settled"] == [str(ancestor)]
            assert request["ancestor_prefix_bytes"] == [len(str(ancestor).encode())]
            assert options["allow_bundled_helper"] is True
            return {
                "schema": readiness._RESULT_SCHEMA,
                "status": "ok",
                "request_id": request["request_id"],
                "workspace": str(workspace),
                "ancestor": str(ancestor),
            }
        assert feature == "native-hook-workspace-registration-plan-v1"
        assert command == "hook-workspace-overlay-plan"
        assert request["workspace"] == str(workspace)
        assert request.get("reuse_with", request.get("readiness")) == second_reply.get(
            "reuse_with", second_reply.get("readiness")
        )
        assert options["allow_bundled_helper"] is True
        assert isinstance(options["deadline"], float)
        legacy_calls.append(request)
        return {
            "schema": "guard-hook-workspace-overlay-readiness-result.v1",
            "status": "ok",
            "request_id": request["request_id"] if bound_legacy_answer else "wrong-request",
            "binding": _binding_reply(workspace, snapshot=False)
            if request.get("reuse_with") == ["settled_ancestor"] or request.get("readiness") == "directory_only"
            else None,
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
        assert len(legacy_calls) == int("readiness" in second_reply or "reuse_with" in second_reply)
        assert publisher._publish_event.is_set() is not covered
    finally:
        publisher.close()

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness
from codex_plugin_scanner.guard.hook_review import hook_workspace_convergence as convergence
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher


@pytest.mark.parametrize("answered", [True, False])
def test_cold_timed_hook_starts_publication_before_planning(tmp_path: Path, monkeypatch, answered: bool) -> None:
    binding = {"generation": 42}
    publisher = NativePolicySnapshotPublisher(store=SimpleNamespace(guard_home=tmp_path / "guard-home"))
    assert publisher.workspace_planner_runtime_status() is None
    read_binding = Mock(return_value=None)
    monkeypatch.setattr(publisher, "current_covered_workspace_binding", read_binding)
    monkeypatch.setattr(publisher, "current_snapshot_binding", Mock(return_value=binding))
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    legacy_wait = Mock(return_value=True)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", legacy_wait)
    monkeypatch.setattr(convergence, "_resident_request", Mock(side_effect=AssertionError))
    now = readiness.time.monotonic()
    deadline = now + 1.0
    steps = []

    def observe(_worker, _workspace, step, **options):
        assert options["deadline"] == deadline
        steps.append(step)
        if step["action"] == "wait":
            read_binding.return_value = binding
        return {}

    def runtime_status(**options):
        assert steps == [{"action": "begin"}]
        assert options["deadline_monotonic"] <= deadline
        return SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))

    def plan(_feature, _command, request, **options):
        assert options["deadline"] <= deadline
        if answered:
            return {
                "schema": convergence._RESULT_SCHEMA,
                "result": {
                    "request_id": request["request_id"],
                    "workspace_step": {"action": "wait", "wait_ms": 10},
                },
            }
        return None

    planning = Mock(side_effect=plan)
    monkeypatch.setattr(readiness, "workspace_readiness_step", observe)
    monkeypatch.setattr(convergence, "native_runtime_status", runtime_status)
    monkeypatch.setattr(convergence, "runtime_answer", planning)

    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline) == binding
    planning.assert_called_once()
    if answered:
        assert steps == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
        legacy_wait.assert_not_called()
    else:
        legacy_wait.assert_called_once_with(worker, tmp_path, now=now, deadline=deadline)

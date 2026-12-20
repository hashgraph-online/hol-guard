import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker as owner
from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness
from codex_plugin_scanner.guard.hook_review import hook_workspace_convergence as convergence
from codex_plugin_scanner.guard.hook_review.hook_workspace_driver import FEATURE
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher


@pytest.mark.parametrize("outcome", ["acknowledged", "unavailable", "unsupported"])
@pytest.mark.parametrize("caller_deadline", [False, True])
def test_cold_hook_starts_publication_before_probing_driver(
    tmp_path: Path, monkeypatch, outcome: str, caller_deadline: bool
) -> None:
    binding = {"generation": 42}
    publisher = NativePolicySnapshotPublisher(store=SimpleNamespace(guard_home=tmp_path / "guard-home"))
    assert publisher.workspace_planner_runtime_status() is None
    read_binding = Mock(return_value=None)
    monkeypatch.setattr(publisher, "current_covered_workspace_binding", read_binding)
    monkeypatch.setattr(publisher, "current_snapshot_binding", Mock(return_value=binding))
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    legacy_wait = Mock(return_value=True)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", legacy_wait)
    now = time.monotonic()
    deadline = now + owner._NATIVE_POLICY_READY_TIMEOUT_SECONDS
    requested_deadline = deadline if caller_deadline else None
    steps = []
    runtime = tmp_path / "hol-guard-runtime"

    def observe(_worker, _workspace, step, **options):
        assert options["deadline"] == deadline
        steps.append(step)
        if step["action"] == "wait" and outcome == "acknowledged":
            read_binding.return_value = binding
        return {"publisher_observed": True}

    def runtime_status(**options):
        assert steps == [{"action": "begin"}]
        assert options["deadline_monotonic"] <= deadline
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=runtime),
            capabilities=SimpleNamespace(features=() if outcome == "unsupported" else (FEATURE,)),
        )

    def drive(executable, expires, observe, binding_ready, initial):
        assert (executable, expires, initial) == (runtime, deadline, {"publisher_observed": True})
        observe({"action": "wait", "wait_ms": 10})
        if outcome == "acknowledged":
            assert binding_ready()
        return outcome

    driver = Mock(side_effect=drive)
    monkeypatch.setattr(readiness, "workspace_readiness_step", observe)
    monkeypatch.setattr(convergence, "native_runtime_status", runtime_status)
    monkeypatch.setattr(convergence, "run_workspace_driver", driver)

    result = readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=requested_deadline)
    assert result == (None if outcome == "unavailable" else binding)
    if outcome == "unsupported":
        driver.assert_not_called()
        legacy_wait.assert_called_once_with(worker, tmp_path, now=now, deadline=requested_deadline)
    else:
        driver.assert_called_once()
        assert steps == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
        legacy_wait.assert_not_called()

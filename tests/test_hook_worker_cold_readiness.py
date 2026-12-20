import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness
from codex_plugin_scanner.guard.hook_review import hook_workspace_convergence as convergence
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher


@pytest.mark.parametrize("answer_from", ["resident", "standalone", "standalone_then_busy", None])
def test_cold_timed_hook_starts_publication_before_planning(
    tmp_path: Path, monkeypatch, answer_from: str | None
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
    now = readiness.time.monotonic()
    deadline = now + 1.0
    steps = []

    def observe(_worker, _workspace, step, **options):
        assert options["deadline"] == deadline
        steps.append(step)
        if step["action"] == "wait" and answer_from != "standalone_then_busy":
            read_binding.return_value = binding
        return {}

    def runtime_status(**options):
        assert steps == [{"action": "begin"}]
        assert options["deadline_monotonic"] <= deadline
        return SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))

    def plan(request):
        return {
            "schema": convergence._RESULT_SCHEMA,
            "result": {
                "request_id": request["request_id"],
                "workspace_step": {"action": "wait", "wait_ms": 10},
            },
        }

    def resident_plan(**options):
        assert options["guard_home"] == publisher.guard_home
        assert options["idle_only"] is True
        assert options["deadline_monotonic"] <= deadline
        return plan(options["request"]) if answer_from == "resident" else None

    def standalone_plan(_feature, _command, request, **options):
        assert options["deadline"] <= deadline
        assert options["bounded_input"] is True
        return plan(request) if answer_from in {"standalone", "standalone_then_busy"} else None

    resident = Mock(side_effect=resident_plan)
    standalone = Mock(side_effect=standalone_plan)
    monkeypatch.setattr(readiness, "workspace_readiness_step", observe)
    monkeypatch.setattr(convergence, "native_runtime_status", runtime_status)
    monkeypatch.setattr(convergence, "_resident_request", resident)
    monkeypatch.setattr(convergence, "runtime_answer", standalone)

    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline) == binding
    assert resident.call_count == (2 if answer_from == "standalone_then_busy" else 1)
    if answer_from == "resident":
        standalone.assert_not_called()
    else:
        standalone.assert_called_once()
    if answer_from in {"resident", "standalone"}:
        assert steps == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
        legacy_wait.assert_not_called()
    else:
        legacy_wait.assert_called_once_with(worker, tmp_path, now=now, deadline=deadline)


def test_cold_planner_cleanup_does_not_extend_hook_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()
    release = threading.Event()
    returned = threading.Event()
    answers: list[dict[str, object] | None] = []

    def launch(*_args, **_options) -> dict[str, object]:
        started.set()
        assert release.wait(5.0)
        return {"result": "late"}

    def plan() -> None:
        answers.append(convergence._cold_workspace_plan({}, time.monotonic() + 0.25))
        returned.set()

    runtime = Mock(side_effect=launch)
    monkeypatch.setattr(convergence, "runtime_answer", runtime)
    caller = threading.Thread(target=plan)
    caller.start()
    try:
        assert started.wait(2.0)
        assert returned.wait(2.0)
        assert answers == [None]
        assert convergence._cold_workspace_plan({}, time.monotonic() + 1.0) is None
        runtime.assert_called_once()
    finally:
        release.set()
        caller.join(5.0)
        assert convergence._COLD_PLAN_SLOT.acquire(timeout=2.0)
        convergence._COLD_PLAN_SLOT.release()

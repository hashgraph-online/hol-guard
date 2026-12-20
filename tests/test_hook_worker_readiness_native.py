import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness
from codex_plugin_scanner.guard.hook_review import hook_workspace_convergence as convergence
from codex_plugin_scanner.guard.hook_review.hook_workspace_driver import FEATURE
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


def test_native_driver_observes_an_ack_after_one_wait() -> None:
    status = native_runtime_status()
    if status.capabilities is None or FEATURE not in status.capabilities.features:
        pytest.skip("runtime lacks the workspace convergence driver")
    assert status.identity is not None
    registration = {"receipt": {"publisher": "a" * 32, "workspace": "/example"}}
    pending = {
        "workspace_preparation": {"acknowledged": False, "covered_by_ack": False, "overlay_pending": True},
        "workspace_convergence": {
            "closed": False,
            "can_wait": True,
            "can_nudge": True,
            "last_error": None,
            "resident_failure_streak": 0,
            "remaining_ms": 1000,
        },
        "workspace_registration": registration,
    }
    observe = Mock(return_value=pending)
    binding = Mock(side_effect=[False, True])
    outcome = convergence.converge_direct_workspace(
        time.monotonic() + 2,
        observe,
        binding_ready=binding,
        resident=(status.identity.path.parent, status),
    )
    assert outcome == "acknowledged"
    assert [call.args[0] for call in observe.call_args_list] == [
        {"action": "begin"},
        {"action": "wait", "wait_ms": 500, "workspace_registration": registration},
    ]


@pytest.mark.parametrize("acknowledged", [True, False])
def test_lost_driver_reply_does_not_restart_publication(tmp_path: Path, monkeypatch, acknowledged: bool) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        capabilities=SimpleNamespace(features=(convergence._FEATURE, FEATURE)),
    )
    monkeypatch.setattr(convergence, "run_workspace_driver", Mock(return_value="unavailable"))
    observation = Mock(side_effect=AssertionError("unexpected compatibility publication"))
    outcome = convergence.converge_direct_workspace(
        time.monotonic() + 1,
        observation,
        binding_ready=lambda: acknowledged,
        resident=(tmp_path, status),
    )
    assert outcome == ("acknowledged" if acknowledged else "refused")
    observation.assert_not_called()


def test_direct_workspace_reuses_a_settled_binding_without_launching_a_planner(tmp_path: Path, monkeypatch) -> None:
    binding = {"generation": 42}
    current_binding = Mock(return_value=binding)
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_covered_workspace_binding=current_binding)
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "converge_direct_workspace", Mock(side_effect=AssertionError))

    assert (
        readiness.prepare_workspace_policy(worker, tmp_path, now=readiness.time.monotonic(), for_readiness=True)
        == binding
    )
    current_binding.assert_called_once_with(tmp_path, include_proof=True, established_only=True)


def test_timed_hook_uses_existing_publisher_wait_without_standalone_planner(tmp_path: Path, monkeypatch) -> None:
    binding = {"generation": 42}
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_snapshot_binding=Mock(return_value=binding))
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    wait = Mock(return_value=True)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", wait)
    monkeypatch.setattr(readiness, "converge_direct_workspace", Mock(side_effect=AssertionError))

    now = readiness.time.monotonic()
    deadline = now + 1.0
    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline) == binding
    wait.assert_called_once_with(worker, tmp_path, now=now, deadline=deadline)


@pytest.mark.parametrize("action", ["wait", "refuse", None])
def test_timed_hook_borrows_the_resident_planner(tmp_path: Path, monkeypatch, action: str | None) -> None:
    binding = {"generation": 42}
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(features=(convergence._FEATURE,)),
    )
    current_binding = Mock(return_value=None)
    publisher = NativePolicySnapshotPublisher(store=SimpleNamespace(guard_home=tmp_path / "guard-home"))
    publisher._last_runtime_status = status
    assert publisher.current_runtime_status() is None
    monkeypatch.setattr(publisher, "current_covered_workspace_binding", current_binding)
    monkeypatch.setattr(publisher, "current_snapshot_binding", Mock(return_value=binding))
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    legacy_wait = Mock(return_value=True)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", legacy_wait)
    monkeypatch.setattr(convergence, "runtime_answer", Mock(side_effect=AssertionError))
    monkeypatch.setattr(convergence, "native_runtime_status", Mock(side_effect=AssertionError))

    def observe(_worker, _workspace, step, **_kwargs):
        if step == {"action": "wait", "wait_ms": 10}:
            current_binding.return_value = binding
        return {}

    def resident_plan(**options):
        assert options["idle_only"] is True
        assert options["status"] is status
        assert 0 < options["timeout_seconds"] <= convergence._RESIDENT_PROBE_BUDGET
        assert options["deadline_monotonic"] <= deadline
        if action is not None:
            workspace_step: dict[str, object] = {"action": action}
            if action == "wait":
                workspace_step["wait_ms"] = 10
            return {
                "schema": convergence._RESULT_SCHEMA,
                "result": {
                    "request_id": options["request"]["request_id"],
                    "workspace_step": workspace_step,
                },
            }
        return None

    planner = Mock(side_effect=resident_plan)
    step = Mock(side_effect=observe)
    monkeypatch.setattr(convergence, "_resident_request", planner)
    monkeypatch.setattr(readiness, "workspace_readiness_step", step)

    now = readiness.time.monotonic()
    deadline = now + 1.0
    expected = None if action == "refuse" else binding
    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline) == expected
    planner.assert_called_once()
    assert step.call_args_list[0].args[2] == {"action": "begin"}
    if action == "wait":
        assert step.call_args_list[1].args[2] == {"action": "wait", "wait_ms": 10}
    else:
        step.assert_called_once()
    if action is None:
        legacy_wait.assert_called_once_with(worker, tmp_path, now=now, deadline=deadline)
    else:
        legacy_wait.assert_not_called()


def test_direct_workspace_planner_shares_the_hook_deadline(monkeypatch) -> None:
    monkeypatch.setattr(convergence.time, "monotonic", lambda: 10.0)
    status = SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))
    monkeypatch.setattr(convergence, "native_runtime_status", Mock(return_value=status))
    planner = Mock(return_value=None)
    monkeypatch.setattr(convergence, "runtime_answer", planner)

    assert convergence.converge_direct_workspace(10.01, lambda _: {}) == "unavailable"
    assert planner.call_args.kwargs["deadline"] == 10.01
    planner.reset_mock()
    assert convergence.converge_direct_workspace(10.0, lambda _: {}) == "unavailable"
    planner.assert_not_called()


def test_direct_workspace_retries_an_unanswered_plan_without_repeating_registration(monkeypatch) -> None:
    now = 10.0

    def advance(pause: float) -> None:
        nonlocal now
        now += pause

    monkeypatch.setattr(convergence.time, "monotonic", lambda: now)
    monkeypatch.setattr(convergence.time, "sleep", advance)
    status = SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))
    monkeypatch.setattr(convergence, "native_runtime_status", Mock(return_value=status))
    observe = Mock(return_value={})
    plans = iter([None, {"action": "wait", "wait_ms": 10}, {"action": "ready"}])

    def native_plan(_feature: str, _command: str, request: dict[str, object], **_kwargs: object) -> object:
        plan = next(plans)
        if plan is None:
            return None
        return {
            "schema": convergence._RESULT_SCHEMA,
            "result": {"request_id": request["request_id"], "workspace_step": plan},
        }

    planner = Mock(side_effect=native_plan)
    monkeypatch.setattr(convergence, "runtime_answer", planner)

    assert convergence.converge_direct_workspace(11.0, observe) == "ready"
    assert [call.args[0] for call in observe.call_args_list] == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
    assert planner.call_count == 3
    first, retried, _ = [call.args[2]["direct_workspace_step"] for call in planner.call_args_list]
    assert first["after_begin"] is retried["after_begin"] is True
    assert retried["remaining_ms"] < first["remaining_ms"]


def test_direct_workspace_reads_ack_after_wait_without_another_planner_call(tmp_path: Path, monkeypatch) -> None:
    binding = {"generation": 42}
    current_binding = Mock(side_effect=[None, None, binding, binding])
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_covered_workspace_binding=current_binding)
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    observe = Mock(return_value={})
    monkeypatch.setattr(readiness, "workspace_readiness_step", observe)
    status = SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))
    monkeypatch.setattr(convergence, "native_runtime_status", Mock(return_value=status))

    def wait_plan(_feature: str, _command: str, request: dict[str, object], **_kwargs: object) -> dict[str, object]:
        return {
            "schema": convergence._RESULT_SCHEMA,
            "result": {"request_id": request["request_id"], "workspace_step": {"action": "wait", "wait_ms": 10}},
        }

    planner = Mock(side_effect=wait_plan)
    monkeypatch.setattr(convergence, "runtime_answer", planner)

    assert (
        readiness.prepare_workspace_policy(worker, tmp_path, now=readiness.time.monotonic(), for_readiness=True)
        == binding
    )
    planner.assert_called_once()
    assert [call.args[2] for call in observe.call_args_list] == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
    assert [call.kwargs for call in current_binding.call_args_list] == [
        {"include_proof": True, "established_only": True},
        {"established_only": True},
        {"established_only": True},
        {"include_proof": True, "established_only": True},
    ]


def test_direct_workspace_reads_ack_during_an_unanswered_plan(monkeypatch) -> None:
    status = SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))
    monkeypatch.setattr(convergence, "native_runtime_status", Mock(return_value=status))
    planner = Mock(return_value=None)
    monkeypatch.setattr(convergence, "runtime_answer", planner)
    retry_pause = Mock(side_effect=AssertionError)
    monkeypatch.setattr(convergence.time, "sleep", retry_pause)
    observe = Mock(return_value={})
    binding_ready = Mock(side_effect=[False, True])
    deadline = convergence.time.monotonic() + 1

    result = convergence.converge_direct_workspace(deadline, observe, binding_ready=binding_ready)

    assert result == "acknowledged"
    observe.assert_called_once_with({"action": "begin"})
    planner.assert_called_once()
    retry_pause.assert_not_called()


@pytest.mark.parametrize(
    ("plan", "expected"),
    [({"action": "wait", "wait_ms": 10}, "acknowledged"), ({"action": "refuse"}, "refused")],
)
def test_resident_workspace_plan_racing_with_ack(tmp_path: Path, monkeypatch, plan, expected) -> None:
    status = SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,)))
    observe = Mock(return_value={})
    binding_ready = Mock(side_effect=[False, True])

    def resident_plan(**kwargs):
        return {
            "schema": convergence._RESULT_SCHEMA,
            "result": {"request_id": kwargs["request"]["request_id"], "workspace_step": plan},
        }

    monkeypatch.setattr(convergence, "_resident_request", resident_plan)

    result = convergence.converge_direct_workspace(
        convergence.time.monotonic() + 1, observe, binding_ready=binding_ready, resident=(tmp_path, status)
    )

    assert result == expected
    observe.assert_called_once_with({"action": "begin"})


def test_direct_workspace_rechecks_the_covered_binding_after_native_readiness(tmp_path: Path, monkeypatch) -> None:
    publisher = SimpleNamespace(
        guard_home=tmp_path / "guard-home",
        current_covered_workspace_binding=Mock(return_value=None),
    )
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    observation = {"workspace_preparation": {"acknowledged": True, "covered_by_ack": True, "overlay_pending": False}}
    step = Mock(return_value=observation)
    monkeypatch.setattr(readiness, "workspace_readiness_step", step)
    runtime_status = Mock(return_value=SimpleNamespace(capabilities=SimpleNamespace(features=(convergence._FEATURE,))))
    monkeypatch.setattr(convergence, "native_runtime_status", runtime_status)
    actions = iter([{"action": "wait", "wait_ms": 10}, {"action": "ready"}])

    def native_plan(_feature: str, _command: str, request: dict[str, object], **_kwargs: object) -> dict[str, object]:
        return {
            "schema": "guard-hook-policy-admission-result.v1",
            "result": {"request_id": request["request_id"], "workspace_step": next(actions)},
        }

    monkeypatch.setattr(convergence, "runtime_answer", native_plan)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", Mock(side_effect=AssertionError))

    now = readiness.time.monotonic()
    deadline = now + 1.0
    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline, for_readiness=True) is None
    assert runtime_status.call_args.kwargs["backoff_on_probe_failure"] is False
    assert [call.args[2] for call in step.call_args_list] == [{"action": "begin"}, {"action": "wait", "wait_ms": 10}]
    assert [call.kwargs for call in publisher.current_covered_workspace_binding.call_args_list] == [
        {"include_proof": True, "established_only": True},
        {"established_only": True},
        {"established_only": True},
        {"include_proof": True, "probe_deadline": deadline},
    ]


@pytest.mark.parametrize("outcome", ["unavailable", "refused"])
def test_direct_workspace_binding_on_planner_failure(tmp_path: Path, monkeypatch, outcome: str) -> None:
    binding = {"generation": 42}
    current_binding = Mock(side_effect=[None, binding])
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_covered_workspace_binding=current_binding)
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "converge_direct_workspace", lambda *_args, **_kwargs: outcome)
    monkeypatch.setattr(readiness, "_wait_for_workspace_publication", Mock(side_effect=AssertionError))

    result = readiness.prepare_workspace_policy(worker, tmp_path, now=readiness.time.monotonic(), for_readiness=True)
    if outcome == "unavailable":
        assert result == binding
        assert [call.kwargs for call in current_binding.call_args_list] == [
            {"include_proof": True, "established_only": True},
            {"include_proof": True},
        ]
    else:
        assert result is None
        current_binding.assert_called_once_with(tmp_path, include_proof=True, established_only=True)


def test_native_admission_posture_is_transported_to_rust(monkeypatch, tmp_path: Path) -> None:
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_runtime_status=lambda: object())
    requests: list[dict[str, object]] = []
    call_options: dict[str, object] = {}

    def resident_request(**kwargs: object) -> dict[str, object]:
        call_options.update(kwargs)
        request = kwargs["request"]
        assert isinstance(request, dict)
        requests.append(request)
        return {
            "schema": "guard-hook-policy-admission-result.v1",
            "result": {
                "request_id": request["request_id"],
                "wait_for_ack": False,
            },
        }

    monkeypatch.setattr(readiness, "_resident_request", resident_request)

    assert (
        readiness._native_wait_for_ack(publisher, "native_client_timed_out", 4, readiness.time.monotonic() + 1.0)
        is False
    )
    assert requests[0]["schema"] == "guard-hook-policy-admission-request.v1"
    assert requests[0]["last_error"] == "native_client_timed_out"
    assert requests[0]["resident_failure_streak"] == 4
    assert call_options["diagnostic"] is True
    assert isinstance(call_options["timeout_seconds"], float)
    assert 0 < call_options["timeout_seconds"] <= 0.1


def test_missing_resident_admission_uses_standalone_rust_posture(tmp_path: Path, monkeypatch) -> None:
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_runtime_status=lambda: object())
    monkeypatch.setattr(readiness, "_resident_request", lambda **_kwargs: None)
    monkeypatch.setattr(
        readiness,
        "runtime_answer",
        lambda _feature, _command, request, **_kwargs: {
            "result": {"request_id": request["request_id"], "wait_for_ack": False}
        },
    )

    assert (
        readiness._native_wait_for_ack(publisher, "native_client_timed_out", 1, readiness.time.monotonic() + 1.0)
        is False
    )


def test_expired_resident_probe_still_uses_bounded_standalone_posture(monkeypatch, tmp_path: Path) -> None:
    publisher = type("Publisher", (), {"guard_home": tmp_path / "guard-home"})()
    clock = SimpleNamespace(now=0.0)
    standalone_deadlines: list[float] = []

    def monotonic() -> float:
        return clock.now

    def status(*, deadline_monotonic: float) -> object:
        assert deadline_monotonic == 0.05
        clock.now = 0.06
        return object()

    def resident_request(**_kwargs: object) -> dict[str, object]:
        raise AssertionError("resident request exceeded its sub-deadline")

    def runtime_answer(_feature: str, _command: str, request: dict[str, object], **kwargs: object) -> dict[str, object]:
        assert isinstance(kwargs["deadline"], float)
        standalone_deadlines.append(kwargs["deadline"])
        return {"result": {"request_id": request["request_id"], "wait_for_ack": False}}

    monkeypatch.setattr(readiness.time, "monotonic", monotonic)
    monkeypatch.setattr(readiness, "native_runtime_status", status)
    monkeypatch.setattr(readiness, "_resident_request", resident_request)
    monkeypatch.setattr(readiness, "runtime_answer", runtime_answer)

    assert readiness._native_wait_for_ack(publisher, "native_client_timed_out", 1, 0.1) is False
    assert standalone_deadlines == [0.1]


def test_wait_loop_honors_rust_fail_fast_posture_before_first_ack(monkeypatch) -> None:
    class Publisher:
        closed = False
        last_error = "native_policy_snapshot_ack_mismatch"

        def __init__(self) -> None:
            self.waits = 0
            self.nudges = 0

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return True

        def wait_until_ready(self, _deadline: float) -> bool:
            self.waits += 1
            return False

        def resident_failure_streak(self) -> int:
            return 0

        def current_runtime_status(self) -> None:
            return None

    publisher = Publisher()
    calls: list[object] = []

    def native_wait(*args: object) -> bool:
        calls.append(args)
        return False

    monkeypatch.setattr(readiness, "_native_wait_for_ack", native_wait)

    readiness._wait_nudging_publisher(
        publisher,
        publisher.wait_until_ready,
        readiness.time.monotonic() + 1.0,
        workspace=None,
        pending=False,
    )

    assert publisher.nudges == 2
    assert publisher.waits == 1
    assert len(calls) == 1


def test_undecidable_initial_timeout_does_not_recreate_python_wait_policy(monkeypatch) -> None:
    class Publisher:
        _publish_native_policy = True
        last_error = "native_client_timed_out"
        guard_home = Path("guard-home")

        def __init__(self) -> None:
            self.waits = 0
            self.nudges = 0

        def start(self) -> None:
            return

        def register_workspace(self, *_args: object, **_kwargs: object) -> bool:
            return False

        def current_snapshot_binding(self) -> None:
            return None

        def current_snapshot(self) -> None:
            return None

        def resident_failure_streak(self) -> int:
            return 0

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return True

        def wait_until_ready(self, *_args: object, **_kwargs: object) -> bool:
            self.waits += 1
            return False

    publisher = Publisher()
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher, store=None)
    monkeypatch.setattr(convergence, "native_runtime_status", lambda **_: SimpleNamespace(capabilities=None))
    monkeypatch.setattr(readiness, "_native_wait_for_ack", lambda *_args: None)

    readiness.prepare_workspace_policy(
        worker,
        None,
        deadline=readiness.time.monotonic() + 1.0,
        now=readiness.time.monotonic(),
    )

    assert publisher.waits == 0
    assert publisher.nudges == 1


def test_missing_decision_for_transient_publication_never_starts_a_wait(monkeypatch) -> None:
    publisher = Mock(last_error="native_policy_snapshot_resident_changed", closed=False)
    publisher.current_snapshot_binding.return_value = None
    publisher.current_snapshot.return_value = None
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "runtime_answer", lambda *_args, **_kwargs: None)
    now = readiness.time.monotonic()
    assert readiness.prepare_workspace_policy(worker, None, deadline=now + 1, now=now) is None
    publisher.wait_until_ready.assert_not_called()
    publisher.nudge_retry.assert_called_once()


def test_changed_error_requires_new_decision_even_with_same_streak(monkeypatch) -> None:
    publisher = Mock(last_error="native_policy_snapshot_expired", closed=False)
    publisher.resident_failure_streak.return_value = 0
    admission = Mock(return_value=None)
    monkeypatch.setattr(readiness, "_native_wait_for_ack", admission)

    def wait(_deadline: float) -> bool:
        if publisher.nudge_retry.call_count == 2:
            publisher.last_error = "native_approval_authority_busy"
        return False

    deadline = readiness.time.monotonic() + 1
    readiness._wait_nudging_publisher(
        publisher, wait, deadline, workspace=None, pending=False, authorized=("native_policy_snapshot_expired", 0)
    )
    admission.assert_called_once_with(publisher, "native_approval_authority_busy", 0, deadline)
    assert publisher.nudge_retry.call_count == 3


def test_failed_renewal_uses_current_ack_without_probing(monkeypatch) -> None:
    publisher = Mock(last_error="native_client_timed_out", closed=False)
    publisher.workspace_admissible_without_overlay.return_value = False
    publisher.workspace_policy_pending.return_value = False
    publisher.current_snapshot_binding.return_value = {"generation": 42}
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    admission = Mock(return_value=False)
    monkeypatch.setattr(readiness, "_native_wait_for_ack", admission)
    now = readiness.time.monotonic()
    assert readiness.prepare_workspace_policy(worker, None, deadline=now + 1, now=now) == {"generation": 42}
    admission.assert_not_called()
    publisher.workspace_policy_pending.return_value = True
    assert readiness.prepare_workspace_policy(worker, None, deadline=now + 1, now=now) is None
    admission.assert_called_once()
    publisher.wait_until_ready.assert_not_called()

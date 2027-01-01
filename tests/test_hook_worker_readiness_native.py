import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_runtime import native_runtime_status


@pytest.mark.parametrize(
    "step",
    [
        {"action": ["begin"]},
        {"action": "begin", "wait_ms": 1},
        {"action": "retry", "wait_ms": True},
        {"action": "wait", "wait_ms": 25_001},
        {"action": "wait", "wait_ms": 0},
        {"action": "confirm"},
    ],
)
def test_unknown_publisher_calls_never_start_registration(tmp_path: Path, step: dict[str, object]) -> None:
    publisher = Mock()
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    assert (
        readiness.workspace_readiness_step(worker, tmp_path, step, deadline=time.monotonic() + 1, include_proof=True)
        == {}
    )
    assert publisher.mock_calls == []


def test_close_during_retry_prevents_condition_wait(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    publisher = Mock(closed=False, last_error=None)
    publisher.nudge_retry.side_effect = lambda: setattr(publisher, "closed", True)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "_readiness_observation", Mock(return_value={}))
    result = readiness.workspace_readiness_step(
        worker, tmp_path, {"action": "retry", "wait_ms": 20}, deadline=time.monotonic() + 2, include_proof=False
    )
    publisher.register_workspace.assert_called_once()
    publisher.nudge_retry.assert_called_once()
    publisher.wait_until_ready.assert_not_called()
    convergence_facts = result["workspace_convergence"]
    assert isinstance(convergence_facts, dict) and convergence_facts["closed"] is True


def test_native_driver_rechecks_binding_when_a_publication_is_withdrawn() -> None:
    status = native_runtime_status()
    if (
        status.capabilities is None
        or readiness.WORKSPACE_STEPS["driver"]["feature"] not in status.capabilities.features
    ):
        pytest.skip("runtime lacks the workspace convergence driver")
    assert status.identity is not None
    registration = {"receipt": {"publisher": "a" * 32, "workspace": "/" + "界" * 800 + "a" * 1680}}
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
    ready = {
        **pending,
        "workspace_preparation": {"acknowledged": True, "covered_by_ack": True, "overlay_pending": False},
    }
    observe = Mock(side_effect=[pending, ready, ready])
    binding = Mock(side_effect=[False, True])
    outcome = readiness._drive(
        time.monotonic() + 2,
        observe,
        binding_ready=binding,
        runtime_status=status,
    )
    assert outcome == "acknowledged"
    assert [call.args[0] for call in observe.call_args_list] == [
        {"action": "begin"},
        {"action": "wait", "wait_ms": 500, "workspace_registration": registration},
        {"action": "retry", "wait_ms": 500, "workspace_registration": registration},
    ]


@pytest.mark.parametrize("acknowledged", [True, False])
def test_lost_driver_reply_does_not_restart_publication(tmp_path: Path, monkeypatch, acknowledged: bool) -> None:
    status = Mock(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        capabilities=SimpleNamespace(features=(readiness.WORKSPACE_STEPS["driver"]["feature"],)),
    )
    exchange = Mock(return_value="unavailable")
    monkeypatch.setattr(readiness, "_exchange_observations", exchange)
    observation = Mock(side_effect=AssertionError("unexpected compatibility publication"))
    outcome = readiness._drive(
        time.monotonic() + 1,
        observation,
        binding_after_loss=lambda: acknowledged,
        runtime_status=status,
    )
    assert outcome == ("acknowledged" if acknowledged else "refused")
    exchange.assert_called_once()
    observation.assert_not_called()


@pytest.mark.parametrize("outcome", ["ready", "unavailable", "refused"])
def test_v1_readiness_uses_the_native_driver_without_replaying_publication(
    tmp_path: Path, monkeypatch, outcome: str
) -> None:
    proof = {"publication": "one"}
    binding = Mock(side_effect=[None, {"generation": 42, "direct_lane_proof": proof}])
    publisher = SimpleNamespace(guard_home=tmp_path, current_covered_workspace_binding=binding)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    runtime = tmp_path / "hol-guard-runtime"
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime),
        capabilities=SimpleNamespace(features=(readiness._PUBLISHER["feature"],)),
    )
    now = time.monotonic()
    deadline = now + 1
    facts = {
        "workspace_preparation": {"acknowledged": True, "covered_by_ack": True, "overlay_pending": False},
        "direct_lane_proof": proof,
    }
    monkeypatch.setattr(readiness, "native_runtime_status", Mock(return_value=status))
    observation = Mock(return_value={**facts, "workspace_convergence": {"remaining_ms": 900}})
    monkeypatch.setattr(readiness, "observe_direct_workspace", observation)

    def drive(executable, expires, observe, _binding_ready, _initial):
        assert (executable, expires) == (runtime, deadline)
        assert observe({"action": "begin"})["workspace_convergence"] == {"remaining_ms": 900}
        return outcome

    monkeypatch.setattr(readiness, "_exchange_observations", drive)

    assert readiness.workspace_readiness_facts(worker, tmp_path, deadline=deadline, include_proof=True) == facts
    observation.assert_called_once_with(worker, tmp_path, {"action": "begin"}, deadline=deadline, for_readiness=True)
    assert binding.call_count == (1 if outcome == "ready" else 2)


def test_direct_workspace_reuses_a_settled_binding_without_launching_a_planner(tmp_path: Path, monkeypatch) -> None:
    binding = {"generation": 42}
    current_binding = Mock(return_value=binding)
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_covered_workspace_binding=current_binding)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "_drive", Mock(side_effect=AssertionError))

    assert (
        readiness.prepare_workspace_policy(worker, tmp_path, now=readiness.time.monotonic(), for_readiness=True)
        == binding
    )
    current_binding.assert_called_once_with(tmp_path, include_proof=True, established_only=True)


def test_missing_driver_never_uses_a_home_ack_for_an_unproven_workspace(tmp_path: Path, monkeypatch) -> None:
    binding = {"generation": 42}
    publisher = SimpleNamespace(
        guard_home=tmp_path / "guard-home",
        current_snapshot_binding=Mock(return_value=binding),
        wait_until_ready=Mock(side_effect=AssertionError),
        register_workspace=Mock(side_effect=AssertionError),
        current_covered_workspace_binding=Mock(return_value=None),
    )
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "driver_path", Mock(return_value=None))
    monkeypatch.setattr(readiness, "native_runtime_status", Mock(return_value=object()))
    now = time.monotonic()

    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=now + 1) is None
    publisher.current_snapshot_binding.assert_not_called()
    publisher.wait_until_ready.assert_not_called()
    publisher.register_workspace.assert_not_called()


def test_timed_hook_uses_verified_driver_for_existing_publisher(tmp_path: Path, monkeypatch) -> None:
    publisher = NativePolicySnapshotPublisher(store=Mock(guard_home=tmp_path / "guard-home"))
    runtime = tmp_path / "hol-guard-runtime"
    publisher._last_runtime_status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime),
        capabilities=SimpleNamespace(features=(readiness._PUBLISHER["feature"],)),
    )
    binding = {"generation": 42}
    read_binding = Mock(side_effect=[None, None, binding])
    monkeypatch.setattr(publisher, "current_covered_workspace_binding", read_binding)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(readiness, "native_runtime_status", Mock(side_effect=AssertionError))
    step = Mock(return_value={})
    monkeypatch.setattr(readiness, "workspace_readiness_step", step)
    now = time.monotonic()
    deadline = now + 1

    def drive(executable, expires, observe, binding_ready, initial):
        assert (executable, expires, initial) == (runtime, deadline, None)
        observe({"action": "begin"})
        assert binding_ready() is False
        assert binding_ready()
        return "acknowledged"

    monkeypatch.setattr(readiness, "_exchange_observations", drive)
    assert readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline) == binding
    assert step.call_args.args[2] == {"action": "begin"}
    assert read_binding.call_args.kwargs == {"probe_deadline": deadline}


@pytest.mark.parametrize("outcome", ["acknowledged", "refused"])
def test_direct_workspace_binding_after_the_driver_finishes(tmp_path: Path, monkeypatch, outcome: str) -> None:
    binding = {"generation": 42}
    current_binding = Mock(side_effect=[None, binding])
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_covered_workspace_binding=current_binding)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher)

    def converge(_deadline, _observe, *, binding_ready, **_kwargs):
        if outcome == "acknowledged":
            assert binding_ready()
        return outcome

    monkeypatch.setattr(readiness, "_drive", converge)

    now = readiness.time.monotonic()
    deadline = now + 1
    result = readiness.prepare_workspace_policy(worker, tmp_path, now=now, deadline=deadline, for_readiness=True)
    if outcome == "acknowledged":
        assert result == binding
        assert [call.kwargs for call in current_binding.call_args_list] == [
            {"include_proof": True, "established_only": True},
            {"include_proof": True, "probe_deadline": deadline},
        ]
    else:
        assert result is None
        current_binding.assert_called_once_with(tmp_path, include_proof=True, established_only=True)

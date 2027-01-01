"""The daemon's preparation signal uses the publisher's latest binding."""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_native_review as review
from codex_plugin_scanner.guard.hook_review import hook_worker_readiness
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.routes import hook_calls
from codex_plugin_scanner.guard.store import GuardStore


@pytest.fixture
def worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HookWorker:
    @contextmanager
    def fence(**_kwargs: object) -> Iterator[bool]:
        yield True

    result = HookWorker(store=GuardStore(tmp_path / "guard"), start_native_policy=False)
    monkeypatch.setattr(review, "native_review_fence", fence)
    monkeypatch.setattr(result.policy_snapshot_publisher, "request_control_binding_refresh", Mock())
    return result


def _review_prompt(worker: HookWorker, workspace: Path, deadline: float) -> dict[str, object]:
    return worker._review_native_edge(
        payload={"hook_event_name": "UserPromptSubmit", "prompt": "What is 2 plus 2?"},
        harness="grok",
        event_name="UserPromptSubmit",
        default_harness="grok",
        home_dir=workspace,
        guard_home=worker.guard_home,
        workspace=workspace,
        deadline=deadline,
        workspace_policy_observed=True,
    )


@pytest.mark.parametrize(("version", "include_proof"), [(1, True), (True, False), (None, False)])
def test_hook_prepare_negotiates_the_workspace_proof(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: object, include_proof: bool
) -> None:
    monkeypatch.setattr(hook_calls, "_server", lambda *_: SimpleNamespace(hook_worker=worker))
    publish = Mock(return_value={"workspace_preparation": {"acknowledged": True}})
    monkeypatch.setattr(hook_worker_readiness, "workspace_readiness_step", publish)
    registration_probe = {"workspace": str(tmp_path), "observed_at_unix_ns": 100, "reuse_with": []}
    registration = {"receipt": None}
    hook_calls.hook_prepare(
        worker.store,
        {
            "workspace": str(tmp_path),
            "remaining_seconds": 1,
            "workspace_preparation_version": 2,
            "workspace_convergence": {"action": "begin"},
            "readiness_proof_version": version,
            "workspace_registration_probe": registration_probe,
            "workspace_registration": registration,
        },
    )
    assert publish.call_args.kwargs["include_proof"] is include_proof
    assert publish.call_args.kwargs["registration_probe"] == registration_probe
    assert publish.call_args.kwargs["registration"] == registration


def test_only_begin_registers_with_the_receipt_protocol(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher = worker.policy_snapshot_publisher
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    other_workspace = tmp_path / "other-workspace"
    other_workspace.mkdir()
    assert publisher.register_workspace(other_workspace)
    monkeypatch.setattr(worker, "_publish_native_policy", True)
    register = Mock(wraps=publisher.register_workspace)
    start = Mock()
    wait = Mock()
    nudge = Mock()
    monkeypatch.setattr(publisher, "register_workspace", register)
    monkeypatch.setattr(publisher, "start", start)
    monkeypatch.setattr(publisher, "wait_until_ready", wait)
    monkeypatch.setattr(publisher, "nudge_retry", nudge)
    monkeypatch.setattr(publisher, "_workspace_registration_owner", "1" * 32)

    def step(action: str, candidate: Path, registration: object = None) -> dict[str, object]:
        request = {"action": action} if action == "begin" else {"action": action, "wait_ms": 20}
        return hook_worker_readiness.workspace_readiness_step(
            worker,
            candidate,
            request,
            deadline=time.monotonic() + 2,
            include_proof=False,
            registration=registration,
        )

    started = step("begin", workspace, {"receipt": None})
    registration = started["workspace_registration"]
    assert registration == {"receipt": publisher.workspace_registration_receipt(workspace)}
    assert registration != {"receipt": None}
    assert step("wait", workspace, registration)["workspace_registration"] == registration
    assert step("retry", workspace, registration)["workspace_registration"] == registration
    assert register.call_count == 1
    assert wait.call_count == 2

    assert step("retry", other_workspace, registration)["workspace_registration"] == {"receipt": None}
    monkeypatch.setattr(publisher, "_workspace_registration_owner", "2" * 32)
    assert step("retry", workspace, registration)["workspace_registration"] == {"receipt": None}
    assert register.call_count == 1
    assert start.call_count == 3
    assert wait.call_count == 2
    assert nudge.call_count == 2

    # The previous daemon sends no receipt and still delegates registration.
    assert "workspace_registration" not in step("wait", workspace)
    assert register.call_count == 2


def test_initial_observation_keeps_the_existing_refresh(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first_binding = {"generation": 1, "mode": "enforce"}
    refreshed_binding = {"generation": 2, "mode": "enforce"}
    observer = Mock(return_value=first_binding)
    wait = Mock(return_value=refreshed_binding)
    monkeypatch.setattr(worker.policy_snapshot_publisher, "current_covered_workspace_binding", observer)
    monkeypatch.setattr(worker, "_native_policy_snapshot", wait)
    native = Mock(
        side_effect=[
            review.NativePolicyBindingRefreshError("native_command_control_authority_not_current"),
            ({"policy_action": "allow"}, True),
        ]
    )
    monkeypatch.setattr(worker, "_review_native_edge_with_snapshot", native)
    plan_refresh = Mock(
        return_value={"decision": {"decision": "refresh", "generation": 2, "replacement_mode": "enforce"}}
    )
    monkeypatch.setattr(review.PolicySourceFenceWait, "plan", plan_refresh)
    deadline = time.monotonic() + 2

    assert _review_prompt(worker, tmp_path, deadline)["policy_action"] == "allow"

    observer.assert_called_once_with(tmp_path)
    wait.assert_called_once_with(tmp_path, deadline=deadline)
    assert [call.kwargs["policy_snapshot"] for call in native.call_args_list] == [first_binding, refreshed_binding]
    assert plan_refresh.call_args.kwargs["snapshot_present"] is True
    assert plan_refresh.call_args.kwargs["snapshot_enforcing"] is True


def test_review_waits_for_a_fresh_binding_if_current_coverage_was_revoked(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    observer = Mock(return_value=None)
    monkeypatch.setattr(worker.policy_snapshot_publisher, "current_covered_workspace_binding", observer)
    wait = Mock(return_value={"generation": 2, "mode": "enforce"})
    monkeypatch.setattr(worker, "_native_policy_snapshot", wait)
    native = Mock(return_value=({"policy_action": "allow"}, True))
    monkeypatch.setattr(worker, "_review_native_edge_with_snapshot", native)
    deadline = time.monotonic() + 2

    assert _review_prompt(worker, tmp_path, deadline)["policy_action"] == "allow"

    observer.assert_called_once_with(tmp_path)
    wait.assert_called_once_with(tmp_path, deadline=deadline)
    native.assert_called_once()
    assert native.call_args.kwargs["policy_snapshot"]["generation"] == 2

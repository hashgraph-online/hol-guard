"""A PostToolUse refresh keeps the original deadline and recording fallback."""

import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_native as native_module
from codex_plugin_scanner.guard.hook_review import hook_worker_native_review as review
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_resident_client import record_native_resident_client_failure_code

from . import test_native_hook_control_refresh

worker = test_native_hook_control_refresh.worker


@pytest.mark.parametrize("prior", ["recorded", "submitted", "uncertain", "none"])
def test_reentered_outage_cannot_submit_activity_twice(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prior: str
) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker_native_evidence import ReviewDelivery
    from codex_plugin_scanner.guard.resident_evidence_edge import PostToolEvidenceAttempt

    attempt = PostToolEvidenceAttempt(uncertain=prior == "uncertain", activity_submitted=prior == "submitted")
    if prior == "recorded":
        assert not attempt.claim_outage_activity("PostToolUse", {"activity_recorded": True})
    writer = Mock()
    monkeypatch.setattr(worker, "_record_post_tool_activity", writer)
    monkeypatch.setattr(native_module, "dispatch_native_review", Mock(return_value=(None, False)))
    monkeypatch.setattr(native_module, "_record_unavailable_native", Mock(return_value={}))
    for _ in range(2):
        worker._review_native_edge_with_snapshot(
            payload={"hook_event_name": "PostToolUse"},
            harness="grok",
            event_name="PostToolUse",
            default_harness="grok",
            home_dir=tmp_path,
            guard_home=tmp_path / "guard",
            workspace=tmp_path,
            deadline=None,
            policy_snapshot=None,
            recording_only=False,
            delivery=ReviewDelivery(attempt=attempt),
        )
    assert writer.call_count == (1 if prior == "none" else 0)


def _post_tool_rejections(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codes: list[str], deadline: float | None
) -> tuple[list[object], list[dict[str, object]]]:
    calls: list[dict[str, object]] = []
    unavailable = Mock(wraps=native_module._record_unavailable_native)

    def reject(**kwargs: object) -> None:
        calls.append(kwargs)
        record_native_resident_client_failure_code(codes[len(calls) - 1])

    monkeypatch.setattr(worker, "_review_raw_hook_native", reject)
    monkeypatch.setattr(native_module, "_record_unavailable_native", unavailable)
    try:
        _response, native_used = worker._review_native_edge_with_snapshot(
            payload={"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "true"}},
            harness="grok",
            event_name="PostToolUse",
            default_harness="grok",
            home_dir=tmp_path,
            guard_home=tmp_path / "guard",
            workspace=tmp_path,
            deadline=deadline,
            policy_snapshot={"mode": "enforce", "generation": 3},
            recording_only=False,
        )
    finally:
        record_native_resident_client_failure_code(None)
    assert native_used is False
    return [call.kwargs["reason_code"] for call in unavailable.call_args_list], calls


@pytest.mark.parametrize("second_failure", ["native_hook_edge_unavailable", review.SNAPSHOT_NOT_CURRENT_ERROR])
def test_superseded_post_tool_snapshot_retries_under_refreshed_binding(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second_failure: str
) -> None:
    # A contained test run publishes its own snapshot while the tool runs, so
    # the result review must rebind instead of answering fail-safe.
    monkeypatch.setattr(worker, "_native_policy_snapshot", Mock(return_value={"generation": 4, "mode": "observe"}))
    refresh = {"decision": "refresh", "generation": 3, "replacement_mode": "any_acknowledged"}
    plan = Mock(return_value={"decision": refresh})
    monkeypatch.setattr(review.PolicySourceFenceWait, "plan", plan)
    # Another supersession must not spend a second refresh or extend the deadline.
    codes = [review.SNAPSHOT_NOT_CURRENT_ERROR, second_failure]
    reasons, calls = _post_tool_rejections(worker, tmp_path, monkeypatch, codes, time.monotonic() + 2)
    assert [call["policy_snapshot"]["generation"] for call in calls] == [3, 4]
    assert [call["observe_mode"] for call in calls] == [False, True]
    plan.assert_called_once()
    assert calls[0]["deadline"] == calls[1]["deadline"]
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_called_once()
    assert worker.policy_snapshot_publisher.request_control_binding_refresh.call_args.args == (3,)
    assert plan.call_args.kwargs["failure_code"] == review.SNAPSHOT_NOT_CURRENT_ERROR
    assert plan.call_args.kwargs["event_name"] == "PostToolUse"
    assert reasons == ["native_post_tool_unavailable"]


@pytest.mark.parametrize(
    "decision",
    [
        {"decision": "unavailable"},
        None,
        {"decision": "refresh", "generation": 4},
        {"decision": "refresh", "replacement_mode": "unknown"},
        {"decision": "refresh", "replacement_mode": "enforce"},
        {"decision": "refresh", "replacement_mode": "any_acknowledged", "generation": 4},
        {"decision": "refresh", "replacement_mode": "any_acknowledged", "generation": 3.0},
    ],
)
def test_post_tool_snapshot_requires_native_refresh_plan(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decision: dict[str, object] | None
) -> None:
    monkeypatch.setattr(review.PolicySourceFenceWait, "plan", Mock(return_value={"decision": decision}))
    reasons, calls = _post_tool_rejections(
        worker, tmp_path, monkeypatch, [review.SNAPSHOT_NOT_CURRENT_ERROR], time.monotonic() + 2
    )
    assert len(calls) == 1
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_not_called()
    assert reasons == ["native_post_tool_unavailable"]


@pytest.mark.parametrize("code", sorted(review.CONTROL_BINDING_REFRESH_ERRORS))
def test_post_tool_control_binding_rejection_does_not_refresh(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    reasons, calls = _post_tool_rejections(worker, tmp_path, monkeypatch, [code], time.monotonic() + 2)
    assert len(calls) == 1
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_not_called()
    assert reasons == ["native_post_tool_unavailable"]


@pytest.mark.parametrize("publish", [True, False])
def test_post_tool_refresh_needs_deadline_and_publisher(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, publish: bool
) -> None:
    monkeypatch.setattr(worker, "_publish_native_policy", publish)
    deadline = None if publish else time.monotonic() + 2
    codes = [review.SNAPSHOT_NOT_CURRENT_ERROR]
    reasons, calls = _post_tool_rejections(worker, tmp_path, monkeypatch, codes, deadline)
    assert len(calls) == 1
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_not_called()
    assert reasons == ["native_post_tool_unavailable"]


@pytest.mark.parametrize("error", [OSError("resident gone"), TimeoutError(), NativePolicySnapshotError("not ready")])
def test_post_tool_refresh_failure_keeps_unavailable_answer(
    worker: HookWorker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    refresh = {"decision": "refresh", "generation": 3, "replacement_mode": "any_acknowledged"}
    plan = Mock(return_value={"decision": refresh})
    monkeypatch.setattr(review.PolicySourceFenceWait, "plan", plan)
    monkeypatch.setattr(worker, "_native_policy_snapshot", Mock(side_effect=error))
    codes = [review.SNAPSHOT_NOT_CURRENT_ERROR]
    reasons, calls = _post_tool_rejections(worker, tmp_path, monkeypatch, codes, time.monotonic() + 2)
    assert len(calls) == 1
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_called_once()
    assert worker.policy_snapshot_publisher.request_control_binding_refresh.call_args.args == (3,)
    assert reasons == ["native_post_tool_unavailable"]

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_policy_fence_window as fence
from codex_plugin_scanner.guard.hook_review import hook_worker_native_review as review


def _run_fence(home, attempt):
    deadline = monotonic() + 5
    wait = fence.PolicySourceFenceWait(deadline, guard_home=home)
    wait.start()
    try:
        review._retry(
            Mock(),
            review._rejection(fence.POLICY_SOURCE_FENCE_ERROR, None, None),
            "PreToolUse",
            home,
            home,
            deadline,
            wait=wait,
            attempt=attempt,
        )
        if not attempt.called:
            wait.abort()
    finally:
        wait.finish()


def test_review_reacquires_its_binding_after_a_source_fence_wait(monkeypatch, tmp_path: Path) -> None:
    wait = Mock()
    wait.plan.side_effect = [None, {"poll": {"sleep_ms": 100, "retry_by_ms": 1500, "attempt_budget_ms": 1750}}]
    monkeypatch.setattr(review, "PolicySourceFenceWait", lambda *_args, **_kwargs: wait)
    attempt = Mock(side_effect=[fence.PolicySourceFenceBusyError(), {"policy_action": "allow"}])
    monkeypatch.setattr(review, "_review_native_edge_once", attempt)

    result = review.review_native_edge(
        Mock(),
        payload={},
        harness="pi",
        event_name="PreToolUse",
        default_harness="pi",
        home_dir=tmp_path,
        guard_home=tmp_path,
        workspace=tmp_path,
        deadline=monotonic() + 5,
        workspace_policy_observed=True,
    )

    assert result == {"policy_action": "allow"}
    assert [call.kwargs["workspace_policy_observed"] for call in attempt.call_args_list] == [True, False]
    assert all(call.kwargs.get("policy_snapshot") is None for call in attempt.call_args_list)
    assert [call.args[0] for call in wait.plan.call_args_list] == ["review_decide", "wait"]
    wait.finish.assert_called_once_with()


def test_bridge_follows_the_native_plan_and_reports_completion(monkeypatch, tmp_path: Path) -> None:
    calls = []

    def request(**kwargs):
        payload = kwargs["request"]
        if payload["action"] == "review_decide":
            return None
        calls.append(kwargs)
        return {
            "result": {
                "request_id": payload["request_id"],
                "poll": {"sleep_ms": 100, "retry_by_ms": 1500, "attempt_budget_ms": 1750},
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    attempt = Mock(return_value={"completed": True})
    before = monotonic()
    _run_fence(tmp_path, attempt)
    after = monotonic()
    assert after - before >= 0.1
    attempt.assert_called_once()
    assert before + 1.75 <= attempt.call_args.args[1] <= after + 1.75
    assert [call["request"]["action"] for call in calls] == ["enter", "wait", "leave"]
    assert calls[1]["required_feature"] == "hook-policy-fence-window-wait-v1"
    assert calls[1]["request"]["remaining_ms"] in range(1, 5001)
    assert calls[2]["required_feature"] == "hook-policy-fence-window-write-v1"
    assert calls[2]["timeout_seconds"] == 0.1
    request_ids = {call["request"]["request_id"] for call in calls}
    assert len(request_ids) == 1
    assert calls[2]["request"] == {
        "schema": "guard-hook-policy-fence-window-request.v1",
        "request_id": request_ids.pop(),
        "guard_home": str(tmp_path.resolve()),
        "action": "leave",
        "admitted": True,
        "persist_events": True,
    }


def test_bridge_consumes_a_resident_retry_plan_without_requesting_wait_again(monkeypatch, tmp_path: Path) -> None:
    calls = []

    def request(**kwargs):
        calls.append(kwargs["request"])
        payload = kwargs["request"]
        poll = {"sleep_ms": 100, "retry_by_ms": 1500, "attempt_budget_ms": 1750}
        return {"result": {"request_id": payload["request_id"], "decision": {"decision": "wait", "poll": poll}}}

    monkeypatch.setattr(fence, "_resident_request", request)
    before = monotonic()
    attempt = Mock(return_value={"completed": True})
    _run_fence(tmp_path, attempt)
    assert [call["action"] for call in calls] == ["enter", "review_decide", "leave"]
    attempt.assert_called_once()
    assert monotonic() - before >= 0.1


@pytest.mark.parametrize("bounded", [True, False])
def test_review_fence_routes_enter_and_leave_through_the_resident_owner(
    monkeypatch, tmp_path: Path, bounded: bool
) -> None:
    calls = []

    def request(**kwargs):
        calls.append(kwargs)
        action = kwargs["request"]["action"]
        if action == "review_enter":
            return {"result": {"request_id": kwargs["request"]["request_id"], "fenced": True}}
        return {"result": {"request_id": kwargs["request"]["request_id"], "released": True}}

    monkeypatch.setattr(fence, "_resident_request", request)
    with fence.native_review_fence(
        policy_snapshot={"command_extensions_bound": True},
        event_name="PreToolUse",
        recording_only=False,
        guard_home=tmp_path,
        deadline=fence.time.monotonic() + 5 if bounded else None,
    ) as fenced:
        assert fenced is (True if bounded else None)

    assert [call["request"]["action"] for call in calls] == ["review_enter", "review_leave"]
    assert all(call["required_feature"] == "hook-review-fence-v1" for call in calls)


@pytest.mark.parametrize(
    ("event", "action", "feature", "diagnostic"),
    [
        ("UserPromptSubmit", "review_decide", "hook-review-fence-v1", False),
        ("PostToolUse", "review_post_tool_decide", "hook-post-tool-review-refresh-v1", True),
    ],
)
def test_resident_review_retry_decision_adapts_the_protocol(
    monkeypatch, tmp_path: Path, event: str, action: str, feature: str, diagnostic: bool
) -> None:
    calls = []

    def request(**kwargs):
        calls.append(kwargs)
        payload = kwargs["request"]
        return {
            "result": {
                "request_id": payload["request_id"],
                "decision": {"decision": "refresh", "generation": 7, "replacement_mode": "any_acknowledged"},
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    result = fence._fence_request(
        action=action,
        guard_home=tmp_path,
        request_id="review-retry",
        failure_code="native_policy_snapshot_not_current",
        event_name=event,
        elapsed_ms=0,
        remaining_ms=900,
        refreshed_once=False,
        publisher_enabled=True,
        snapshot_present=True,
        snapshot_enforcing=False,
        generation=7,
        deadline=None,
    )
    assert result and result["decision"] == {
        "decision": "refresh",
        "generation": 7,
        "replacement_mode": "any_acknowledged",
    }
    assert calls[0]["required_feature"] == feature
    assert calls[0]["diagnostic"] is diagnostic
    assert calls[0]["request"] == {
        "schema": "guard-hook-policy-fence-window-request.v1",
        "request_id": "review-retry",
        "guard_home": str(tmp_path.resolve()),
        "action": action,
        "persist_events": True,
        "failure_code": "native_policy_snapshot_not_current",
        "event_name": event,
        "elapsed_ms": 0,
        "remaining_ms": 900,
        "refreshed_once": False,
        "publisher_enabled": True,
        "snapshot_present": True,
        "snapshot_enforcing": False,
        "generation": 7,
    }


@pytest.mark.parametrize("legacy_reply", [False, True])
def test_legacy_refresh_uses_the_worker_driver(monkeypatch, tmp_path: Path, legacy_reply: bool) -> None:
    def resident(**kwargs):
        if legacy_reply:
            return {"result": {"request_id": kwargs["request"]["request_id"], "decision": {"decision": "refresh"}}}
        return None

    monkeypatch.setattr(fence, "_resident_request", resident)
    worker = Mock(_publish_native_policy=True)
    worker._native_policy_snapshot.return_value = {"generation": 8, "mode": "observe"}
    deadline = monotonic() + 5
    result = review.superseded_post_tool_snapshot(
        worker,
        {"generation": 7, "mode": "observe"},
        "PostToolUse",
        guard_home=tmp_path,
        workspace=tmp_path,
        deadline=deadline,
    )
    assert result == worker._native_policy_snapshot.return_value
    worker.policy_snapshot_publisher.request_control_binding_refresh.assert_called_once_with(7, deadline=deadline)


def test_expired_refresh_never_starts_a_helper(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_stdio

    launch = Mock()
    monkeypatch.setattr(native_stdio, "driver_exchange", launch)
    worker = Mock(_publish_native_policy=True)
    assert (
        review.superseded_post_tool_snapshot(
            worker,
            {"generation": 7, "mode": "observe"},
            "PostToolUse",
            guard_home=tmp_path,
            workspace=tmp_path,
            deadline=monotonic() - 1,
        )
        is None
    )
    launch.assert_not_called()


@pytest.mark.parametrize("answer", [None, False, 1, "true"])
def test_native_review_refusal_does_not_enter_the_compatibility_lock(monkeypatch, tmp_path: Path, answer) -> None:
    monkeypatch.setattr(fence, "_fence_request", lambda *_args, **_kwargs: {"fenced": answer})
    monkeypatch.setattr(
        fence,
        "native_stdio_lease",
        lambda *_args, **_kwargs: pytest.fail("native refusal must not start the compatibility helper"),
    )
    with fence.native_review_fence(
        policy_snapshot={"command_extensions_bound": True},
        event_name="UserPromptSubmit",
        recording_only=False,
        guard_home=tmp_path,
        deadline=None,
    ) as fenced:
        assert fenced is None


def test_missing_resident_review_transport_uses_the_bundled_lease(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(fence, "_fence_request", lambda *_args, **_kwargs: None)
    calls = []

    def legacy_lock(*_args, **kwargs):
        calls.append(kwargs)
        return nullcontext(True)

    monkeypatch.setattr(fence, "native_stdio_lease", legacy_lock)
    with fence.native_review_fence(
        policy_snapshot={"command_extensions_bound": True},
        event_name="PreToolUse",
        recording_only=False,
        guard_home=tmp_path,
        deadline=None,
    ) as fenced:
        assert fenced is True

    assert calls == [{"deadline": None}]


@pytest.mark.parametrize("failure", ["outage", "exhausted", "late_reply", "oversleep", "mismatched_id"])
def test_bridge_never_retries_without_a_live_native_plan(monkeypatch, tmp_path: Path, failure: str) -> None:
    calls = []

    def request(**kwargs):
        payload = kwargs["request"]
        if payload["action"] == "review_decide":
            return None
        calls.append(payload)
        request_id = payload["request_id"]
        if payload["action"] != "wait":
            return {"result": {"request_id": request_id}}
        if failure == "outage":
            return None
        if failure == "late_reply":
            sleep(0.5)
        poll = {"sleep_ms": 100, "retry_by_ms": 250, "attempt_budget_ms": 500}
        if failure == "oversleep":
            poll["sleep_ms"] = 300
        return {
            "result": {
                "request_id": "unrelated" if failure == "mismatched_id" else request_id,
                "poll": None if failure == "exhausted" else poll,
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    attempt = Mock()
    _run_fence(tmp_path, attempt)
    attempt.assert_not_called()
    assert [call["action"] for call in calls] == ["enter", "wait", "leave"]
    assert calls[2]["admitted"] is False

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_policy_fence_window as fence
from codex_plugin_scanner.guard.hook_review import hook_worker_native_review as review


class Clock:
    def __init__(self, oversleep: float = 0.0) -> None:
        self.now = 10.0
        self.oversleep = oversleep
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds + self.oversleep


def test_review_reacquires_its_binding_after_a_source_fence_wait(monkeypatch, tmp_path: Path) -> None:
    wait = Mock(attempt_deadline=12.0, elapsed_ms=0, request_id="test")
    wait.pause.return_value = True
    monkeypatch.setattr(review, "PolicySourceFenceWait", lambda *_args, **_kwargs: wait)
    monkeypatch.setattr(review, "native_review_retry_decision", lambda **_kwargs: None)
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
        deadline=12.0,
        workspace_policy_observed=True,
    )

    assert result == {"policy_action": "allow"}
    assert [call.kwargs["workspace_policy_observed"] for call in attempt.call_args_list] == [True, False]
    assert all(call.kwargs.get("policy_snapshot") is None for call in attempt.call_args_list)
    wait.pause.assert_called_once_with()
    wait.finish.assert_called_once_with()


def test_bridge_follows_the_native_plan_and_reports_completion(monkeypatch, tmp_path: Path) -> None:
    clock = Clock()
    monkeypatch.setattr(fence, "time", clock)
    calls = []

    def request(**kwargs):
        calls.append(kwargs)
        payload = kwargs["request"]
        return {
            "result": {
                "request_id": payload["request_id"],
                "poll": {"sleep_ms": 100, "retry_by_ms": 1500, "attempt_budget_ms": 1750},
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    wait = fence.PolicySourceFenceWait(12.0, guard_home=tmp_path)
    assert wait.attempt_deadline == 12.0
    assert wait.pause() is True
    assert wait.attempt_deadline == 11.75
    assert clock.sleeps == [0.1]
    clock.now = 12.5
    wait.finish()
    assert [call["request"]["action"] for call in calls] == ["enter", "wait", "leave"]
    assert calls[1]["required_feature"] == "hook-policy-fence-window-wait-v1"
    assert calls[1]["request"]["remaining_ms"] == 2000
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
    clock = Clock()
    monkeypatch.setattr(fence, "time", clock)
    calls = []

    def request(**kwargs):
        calls.append(kwargs["request"])
        payload = kwargs["request"]
        return {"result": {"request_id": payload["request_id"]}}

    monkeypatch.setattr(fence, "_resident_request", request)
    wait = fence.PolicySourceFenceWait(12.0, guard_home=tmp_path)
    wait.start()
    assert wait.pause(poll={"sleep_ms": 100, "retry_by_ms": 1500, "attempt_budget_ms": 1750}) is True
    wait.finish()
    assert [call["action"] for call in calls] == ["enter", "leave"]
    assert clock.sleeps == [0.1]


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
    decision = fence.native_review_retry_decision(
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
    assert decision == {"decision": "refresh", "generation": 7, "replacement_mode": "any_acknowledged"}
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
def test_refresh_falls_back_to_a_bounded_standalone_rust_call(monkeypatch, tmp_path: Path, legacy_reply: bool) -> None:
    clock = Clock()
    monkeypatch.setattr(fence, "time", clock)

    def resident(**kwargs):
        clock.now = 10.25
        if legacy_reply:
            return {"result": {"request_id": kwargs["request"]["request_id"], "decision": {"decision": "refresh"}}}
        return None

    def standalone(feature, command, request, *, deadline, output_limit, allow_bundled_helper):
        assert (feature, command) == ("hook-review-refresh-v1", "hook-review-refresh")
        assert allow_bundled_helper is True
        assert deadline == 10.35
        assert output_limit == 4096
        envelope = request()
        assert envelope["remaining_ms"] == 1750
        assert envelope["action"] == "review_post_tool_decide"
        assert envelope["failure_code"] == "native_policy_snapshot_not_current"
        return {
            "schema": "guard-hook-policy-fence-window-result.v1",
            "result": {
                "request_id": envelope["request_id"],
                "decision": {"decision": "refresh", "replacement_mode": "any_acknowledged"},
            },
        }

    monkeypatch.setattr(fence, "_resident_request", resident)
    monkeypatch.setattr(fence, "runtime_answer", standalone)
    assert fence.native_review_retry_decision(
        guard_home=tmp_path,
        request_id="review-retry",
        failure_code="native_policy_snapshot_not_current",
        event_name="PostToolUse",
        elapsed_ms=0,
        remaining_ms=2_000,
        refreshed_once=False,
        publisher_enabled=True,
        snapshot_present=True,
        snapshot_enforcing=False,
        generation=7,
        deadline=12.0,
    ) == {"decision": "refresh", "replacement_mode": "any_acknowledged"}


def test_standalone_refresh_stops_waiting_while_the_launcher_is_still_busy(monkeypatch) -> None:
    started = Event()
    release = Event()
    calls = []

    def blocked(*_args, **_kwargs):
        calls.append(True)
        started.set()
        release.wait(timeout=5.0)
        return {"late": True}

    monkeypatch.setattr(fence, "runtime_answer", blocked)
    try:
        assert fence._standalone_refresh({}, monotonic() + 1.0) is None
        assert started.wait(timeout=1.0)
        assert fence._standalone_refresh({}, monotonic() + 1.0) is None
        assert calls == [True]
    finally:
        release.set()
        if fence._REFRESH_PLAN_SLOT.acquire(timeout=1.0):
            fence._REFRESH_PLAN_SLOT.release()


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
    clock = Clock(oversleep=1.0 if failure == "oversleep" else 0.0)
    monkeypatch.setattr(fence, "time", clock)
    calls = []

    def request(**kwargs):
        payload = kwargs["request"]
        calls.append(payload)
        request_id = payload["request_id"]
        if payload["action"] != "wait":
            return {"result": {"request_id": request_id}}
        if failure == "outage":
            return None
        if failure == "late_reply":
            clock.now += 0.5
        poll = {"sleep_ms": 100, "retry_by_ms": 250, "attempt_budget_ms": 500}
        return {
            "result": {
                "request_id": "unrelated" if failure == "mismatched_id" else request_id,
                "poll": None if failure == "exhausted" else poll,
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    wait = fence.PolicySourceFenceWait(12.0, guard_home=tmp_path)
    assert wait.pause() is False
    wait.finish()
    assert [call["action"] for call in calls] == ["enter", "wait", "leave"]
    assert calls[2]["admitted"] is False
    assert clock.sleeps == ([0.1] if failure == "oversleep" else [])

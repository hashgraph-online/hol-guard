from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_fence_window as fence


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


def test_review_fence_routes_enter_and_leave_through_the_resident_owner(monkeypatch, tmp_path: Path) -> None:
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
        deadline=None,
    ) as fenced:
        assert fenced is True

    assert [call["request"]["action"] for call in calls] == ["review_enter", "review_leave"]
    assert all(call["required_feature"] == "hook-review-fence-v1" for call in calls)


def test_resident_review_retry_decision_adapts_the_protocol(monkeypatch, tmp_path: Path) -> None:
    calls = []

    def request(**kwargs):
        calls.append(kwargs)
        payload = kwargs["request"]
        return {
            "result": {
                "request_id": payload["request_id"],
                "decision": {"decision": "refresh", "generation": 7},
            }
        }

    monkeypatch.setattr(fence, "_resident_request", request)
    decision = fence.native_review_retry_decision(
        guard_home=tmp_path,
        request_id="review-retry",
        failure_code="native_policy_snapshot_not_current",
        event_name="UserPromptSubmit",
        remaining_ms=900,
        refreshed_once=False,
        publisher_enabled=True,
        snapshot_present=True,
        snapshot_enforcing=False,
        generation=7,
        deadline=None,
    )
    assert decision == {"decision": "refresh", "generation": 7}
    assert calls[0]["required_feature"] == "hook-review-fence-v1"
    assert calls[0]["request"] == {
        "schema": "guard-hook-policy-fence-window-request.v1",
        "request_id": "review-retry",
        "guard_home": str(tmp_path.resolve()),
        "action": "review_decide",
        "persist_events": True,
        "failure_code": "native_policy_snapshot_not_current",
        "event_name": "UserPromptSubmit",
        "remaining_ms": 900,
        "refreshed_once": False,
        "publisher_enabled": True,
        "snapshot_present": True,
        "snapshot_enforcing": False,
        "generation": 7,
    }


def test_resident_review_binding_decision_serializes_tokens_and_fails_closed(
    monkeypatch, tmp_path: Path
) -> None:
    calls = []

    def request(**kwargs):
        calls.append(kwargs)
        payload = kwargs["request"]
        return {"result": {"request_id": payload["request_id"], "binding": {"bound": True}}}

    monkeypatch.setattr(fence, "_resident_request", request)
    assert fence.native_review_binding_decision(
        guard_home=tmp_path,
        fenced=False,
        binding_before=(1, b"before"),
        binding_after=(1, b"before"),
        deadline=None,
    ) is True
    payload = calls[0]["request"]
    assert calls[0]["required_feature"] == "hook-review-fence-v1"
    assert payload["action"] == "review_bind"
    assert payload["fenced"] is False
    assert payload["binding_before"] == [1, {"hex": "6265666f7265"}]
    assert payload["binding_after"] == [1, {"hex": "6265666f7265"}]

    def malformed_binding_response(**kwargs):
        request_id = kwargs["request"]["request_id"]
        return {"result": {"request_id": request_id, "binding": {}}}

    monkeypatch.setattr(fence, "_resident_request", malformed_binding_response)
    assert fence.native_review_binding_decision(
        guard_home=tmp_path,
        fenced=None,
        binding_before=("same",),
        binding_after=("same",),
        deadline=None,
    ) is False

    monkeypatch.setattr(
        fence,
        "_resident_request",
        lambda **_kwargs: {"result": {"request_id": "wrong", "binding": {"bound": True}}},
    )
    assert fence.native_review_binding_decision(
        guard_home=tmp_path,
        fenced=None,
        binding_before=("same",),
        binding_after=("same",),
        deadline=None,
    ) is None


def test_native_review_refusal_does_not_enter_the_compatibility_lock(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(fence, "_fence_request", lambda *_args, **_kwargs: {"fenced": None})
    monkeypatch.setattr(
        fence,
        "hold_command_control_authority_lock",
        lambda **_kwargs: pytest.fail("native refusal must not use the Python compatibility lock"),
    )
    with fence.native_review_fence(
        policy_snapshot={"command_extensions_bound": True},
        event_name="UserPromptSubmit",
        recording_only=False,
        guard_home=tmp_path,
        deadline=None,
    ) as fenced:
        assert fenced is None


def test_missing_resident_review_transport_keeps_the_legacy_lock_fallback(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(fence, "_fence_request", lambda *_args, **_kwargs: None)
    calls = []

    def legacy_lock(*_args, **kwargs):
        calls.append(kwargs)
        return nullcontext()

    monkeypatch.setattr(fence, "hold_command_control_authority_lock", legacy_lock)
    with fence.native_review_fence(
        policy_snapshot={"command_extensions_bound": True},
        event_name="PreToolUse",
        recording_only=False,
        guard_home=tmp_path,
        deadline=None,
    ) as fenced:
        assert fenced is True

    assert calls == [{"timeout_seconds": 0.0, "shared": True}]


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

"""The approval witness is written only for a call let through on an approval."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer
from codex_plugin_scanner.guard.native_hook_review_binding import admission_channels
from codex_plugin_scanner.guard.native_hook_review_binding import admit_accepted_call as write_witness

PAYLOAD = {"tool_call_id": "call-1", "tool_name": "bash", "tool_input": {"command": "ls -la"}}


def admit_accepted_call(store, *, harness, response, payload, pause_action=None, live_result=None, relay_launch=None):
    stage = {"stage": "worker", "claim_saved_approval": True}
    if live_result is not None:
        stage = {
            "stage": "live",
            "completed": live_result["completed"],
            "action": live_result["action"],
            "handled": live_result.get("review_admission_handled", False),
        }
    elif pause_action is not None:
        stage = {"stage": "pause", "action": pause_action, "claim_saved_approval": True, "claimed": False}
    plan = runtime_answer(
        "native-hook-review-admission-plan-v1",
        "hook-review-admission-plan",
        {
            "harness": harness,
            "stage": stage,
            "approval_reuse_status": (response or {}).get("approval_reuse_status"),
            "bridge": callable(getattr(store, "native_review_pause_effect", None)),
            **admission_channels(store),
        },
        output_limit=4096,
        timeout_seconds=5,
        allow_bundled_helper=True,
    )
    assert plan is not None and isinstance(plan["routes"], list)
    return write_witness(
        store,
        harness=harness,
        response=response,
        payload=payload,
        routes=tuple(plan["routes"]),
        pause_action=pause_action,
        relay_launch=relay_launch,
    )


class _Store:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[dict[str, object]] = []
        self._error = error

    def record_native_review_admission(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        if self._error is not None:
            raise self._error
        return True


class _LegacyStore(_Store):
    def record_native_review_admission(self, **kwargs: object) -> object:
        class UnknownMethodError(RuntimeError):
            reason = "native_guard_store_method_unknown"

        raise UnknownMethodError("legacy resident")

    def record_native_admitted_call(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return True


@pytest.mark.parametrize("status", ["accepted", "blocked", "pending", "rejected", "not-applicable", None, True])
def test_adapter_records_only_accepted_evidence(status: object) -> None:
    store = _Store()
    response = {"decision": "allow", "approval_reuse_status": status}
    assert admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response) is response
    if status != "accepted":
        assert store.calls == []
        return
    assert len(store.calls) == 1
    assert store.calls[0]["harness"] == "omp"
    assert store.calls[0]["payload"] == {"tool_call_id": "call-1", "tool_name": "bash"}
    assert store.calls[0]["approval_reuse_status"] == "accepted"
    assert isinstance(store.calls[0]["now"], str)


def test_live_admission_requires_final_unhandled_allow() -> None:
    store = _Store()
    response = {"approval_reuse_status": "accepted"}
    for result in (
        {"completed": False, "action": "allow"},
        {"completed": True, "action": "allow", "review_admission_handled": True},
        {"completed": True, "action": "deny"},
        {"completed": True, "action": "allow", "review_admission_handled": 0},
    ):
        admit_accepted_call(store, harness="codex", payload=PAYLOAD, response=response, live_result=result)
        assert not store.calls
    admit_accepted_call(
        store, harness="codex", payload=PAYLOAD, response=response, live_result={"completed": True, "action": "allow"}
    )
    assert len(store.calls) == 1


def test_lost_pause_reply_never_replays_an_accepted_witness() -> None:
    class LostReply(_Store):
        def native_review_pause_effect(self, **kwargs: object) -> None:
            self.calls.append(kwargs)
            raise OSError("lost acknowledgement")

        def record_native_admitted_call(self, **_kwargs: object) -> None:
            pytest.fail("unexpected legacy fallback")

    store = LostReply()
    response = {"approval_reuse_status": "accepted"}
    admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response, pause_action="custom_response")
    assert len(store.calls) == 1
    assert store.calls[0]["action"] == "custom_response"


def test_an_absent_status_never_uses_the_legacy_direct_operation() -> None:
    store = _Store()
    for response in (
        None,
        {"decision": "deny"},
    ):
        assert admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response) is response
    assert store.calls == []


def test_a_failed_write_keeps_the_approved_answer() -> None:
    response = {"decision": "allow", "approval_reuse_status": "accepted"}
    for error in (OSError("busy"), RuntimeError("native"), sqlite3.OperationalError("locked")):
        store = _Store(error)
        assert admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response) is response
    assert admit_accepted_call(object(), harness="omp", payload=PAYLOAD, response=response) is response


def test_legacy_resident_fallback_records_accepted_calls_only() -> None:
    store = _LegacyStore()
    response = {"decision": "allow", "approval_reuse_status": "accepted"}
    assert admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response) is response
    assert len(store.calls) == 1
    assert store.calls[0]["harness"] == "omp"
    assert store.calls[0]["payload"] == {"tool_call_id": "call-1", "tool_name": "bash"}
    assert isinstance(store.calls[0]["now"], str)

    store = _LegacyStore()
    response = {"decision": "allow", "approval_reuse_status": "blocked"}
    assert admit_accepted_call(store, harness="omp", payload=PAYLOAD, response=response) is response
    assert store.calls == []


def test_delivered_daemon_review_writes_once_only_on_accepted_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package_intent_native: Path, native_context_digest: Path
) -> None:
    from tests.test_native_review_exact_action_always import _hook_worker, _verdict

    worker, store = _hook_worker(tmp_path, monkeypatch, *_verdict())
    # Only the saved-decision renderer supplies synthetic status values. The
    # pause, final claim, store protocol and SQLite all run for each call.
    answer: dict[str, object] = {}
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_native_review_approval.native_saved_decision_response",
        lambda *_args, **_kwargs: dict(answer),
    )
    try:
        for call_id, status, expected in [
            ("missing", {}, 0),
            ("null", {"approval_reuse_status": None}, 0),
            ("invalid", {"approval_reuse_status": True}, 0),
            ("blocked", {"approval_reuse_status": "blocked"}, 0),
            ("unspent", {"approval_reuse_status": "accepted"}, 0),
            ("accepted", {"approval_reuse_status": "accepted"}, 1),
            ("accepted", {"approval_reuse_status": "accepted"}, 1),
        ]:
            answer.clear()
            answer.update(status)
            response = worker.review_http_payload(
                payload={
                    "hook_event_name": "PreToolUse",
                    "tool_use_id": call_id,
                    "tool_name": "Bash",
                    "tool_input": {"command": "cat package.json"},
                },
                params={},
                default_harness="claude-code",
                home_dir=tmp_path / "home",
                guard_home=store.guard_home,
                workspace=tmp_path,
                claimed_saved_allow_hash="ungranted" if call_id == "unspent" else None,
            )
            if call_id == "unspent":
                assert response.get("approval_reuse_status") != "accepted"
                assert "native_saved_approval_unavailable" in str(response)
            else:
                assert response.get("approval_reuse_status") == status.get("approval_reuse_status")
            with sqlite3.connect(store.guard_home / "guard.db") as connection:
                (count,) = connection.execute(
                    "select count(*) from guard_continuation_effects where event_name = 'native-review.call-admitted'"
                ).fetchone()
            assert count == expected, call_id
    finally:
        worker.close()


def test_a_relay_launch_hands_the_reviewed_payload_to_the_resident() -> None:
    store = _Store()
    response = {"decision": "allow", "approval_reuse_status": "accepted"}
    launch = {"workspace": "/workspace", "home_dir": "/home"}
    assert (
        admit_accepted_call(store, harness="codex", payload=PAYLOAD, response=response, relay_launch=launch) is response
    )
    assert store.calls[0]["payload"] == {"tool_call_id": "call-1", "tool_name": "bash"}
    assert store.calls[0]["relay_call"] == {**launch, "payload": PAYLOAD}
    store = _Store()
    admit_accepted_call(store, harness="codex", payload=PAYLOAD, response=response)
    assert "relay_call" not in store.calls[0]


def test_the_daemon_review_route_hands_its_launch_to_the_relay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package_intent_native: Path, native_context_digest: Path
) -> None:
    from tests.test_native_review_exact_action_always import _hook_worker, _verdict

    worker, store = _hook_worker(tmp_path, monkeypatch, *_verdict())
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_native_review_approval.native_saved_decision_response",
        lambda *_args, **_kwargs: {"approval_reuse_status": "accepted"},
    )
    seen: list[dict[str, object]] = []

    def admit(_store: object, **kwargs: object) -> object:
        seen.append(kwargs)
        return kwargs["response"]

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_review.hook_worker_native_review.admit_accepted_call", admit)
    try:
        worker.review_http_payload(
            payload={
                "hook_event_name": "PreToolUse",
                "tool_use_id": "accepted",
                "tool_name": "Bash",
                "tool_input": {"command": "cat package.json"},
            },
            params={},
            default_harness="claude-code",
            home_dir=tmp_path / "home",
            guard_home=store.guard_home,
            workspace=tmp_path,
        )
    finally:
        worker.close()
    assert [call["relay_launch"] for call in seen] == [{"workspace": str(tmp_path), "home_dir": str(tmp_path / "home")}]


def test_a_saved_allow_admits_the_call_with_its_launch_the_first_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package_intent_native: Path, native_context_digest: Path
) -> None:
    # The pause records the call's witness first. Without the launch on that first admission, the
    # route's later admission is a duplicate witness and the relay never receives the handoff.
    from tests.test_native_review_exact_action_always import _hook_worker, _verdict

    worker, store = _hook_worker(tmp_path, monkeypatch, *_verdict())
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_native_review_approval.native_saved_decision_response",
        lambda *_args, **_kwargs: {"approval_reuse_status": "accepted"},
    )
    paused: list[dict[str, object]] = []

    original = store.native_review_pause_effect

    def observe(**kwargs):
        if kwargs["method"] == "record_native_review_admission":
            paused.append(kwargs["args"]["relay_call"])
            return True
        return original(**kwargs)

    monkeypatch.setattr(store, "native_review_pause_effect", observe)
    try:
        worker.review_http_payload(
            payload={
                "hook_event_name": "PreToolUse",
                "tool_use_id": "accepted",
                "tool_name": "Bash",
                "tool_input": {"command": "cat package.json"},
            },
            params={},
            default_harness="claude-code",
            home_dir=tmp_path / "home",
            guard_home=store.guard_home,
            workspace=tmp_path,
        )
    finally:
        worker.close()
    launch = {"workspace": str(tmp_path), "home_dir": str(tmp_path / "home")}
    assert [{key: call[key] for key in launch} for call in paused] == [launch]


def test_a_pause_that_may_not_claim_hands_the_relay_no_launch(tmp_path: Path) -> None:
    # Unclaimed, the worker can still reject the accepted response, so the relay gets no handoff.
    from codex_plugin_scanner.guard.native_hook_review_binding import relay_launch

    home = tmp_path / "home"
    assert relay_launch(tmp_path, home, claim=False) is None
    assert relay_launch(tmp_path, None, claim=True) is None
    assert relay_launch(tmp_path, home, claim=True) == {"workspace": str(tmp_path), "home_dir": str(home)}
    assert relay_launch(None, home, claim=False, claimed=True) == {"workspace": None, "home_dir": str(home)}
    assert relay_launch(None, None, claim=False, claimed=True) is None

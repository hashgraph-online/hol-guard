"""The final spend of a claimed Allow once carries the hook's answer-by time.

The claimed allow is only peeked during review and spent after the final
binding check. That spend can wait on the store's write lock; when it gets
there after the hook gave up, it must leave the approval for the retry instead
of using it up on an attempt nobody receives.
"""

from __future__ import annotations

import time
from contextlib import nullcontext
from typing import Any

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_native_review as review_module
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.store import GuardStore

_PAYLOAD = {
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "git status --short"},
}


def _run(
    tmp_path: Any, monkeypatch: Any, answer: str | None, *, event: str = "PreToolUse", claim: bool = True
) -> tuple[dict[str, object], dict[str, Any], int]:
    worker = HookWorker(
        store=GuardStore(tmp_path / "guard-home"),
        wait_for_native_policy=False,
        publish_native_policy=False,
    )
    sent: dict[str, Any] = {}

    def settle(method: str, **kwargs: Any) -> str | None:
        assert method == "finish_claimed_native_review"
        sent.update(kwargs)
        return answer

    def review(**kwargs: Any):
        assert kwargs["claim_saved_approval"] is False
        assert kwargs["defer_accepted_recording"] is True
        return {"policy_action": "allow", "approval_reuse_status": "accepted"}, True

    monkeypatch.setattr(worker, "_review_native_edge_with_snapshot", review)
    monkeypatch.setattr(worker.store, "submit_claimed_review", settle)
    monkeypatch.setattr(review_module, "native_posture_granted", lambda *_a, **_k: False)

    def activity(_worker, _harness, payload, response, _receipt, **_flags):
        sent.setdefault("activities", []).append(payload["hook_event_name"])
        return response

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_native._record_native_pre_activity", activity
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_native._record_unavailable_native",
        lambda _host, _payload, *, reason_code, **_k: {"unavailable": reason_code},
    )
    monkeypatch.setattr(worker, "_apply_structured_unavailable_overlay", lambda response, **_k: response)
    try:
        # Worker startup can wait on a resident. The hook budget starts here.
        deadline = time.monotonic() + 5.0
        expected_ms = int(time.time() * 1000) + 5000
        response = review_module._review_native_edge_once(
            worker,
            payload={**_PAYLOAD, "hook_event_name": event},
            harness="codex",
            event_name=event,
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path / "workspace",
            deadline=deadline,
            claim_saved_approval=claim,
            claimed_saved_allow_hash="sha256:claimed",
            claimed_approval_request_id="req-1",
            policy_snapshot={"generation": 1, "command_extensions_bound": True},
        )
    finally:
        worker.close()
    return response, sent, expected_ms


def test_changed_binding_discards_staged_activity_and_spend(tmp_path, monkeypatch):
    bindings = iter([(1,), (2,)])
    monkeypatch.setattr(review_module, "native_review_fence", lambda **kwargs: nullcontext(None))
    monkeypatch.setattr(review_module, "published_binding_token", lambda *args, **kwargs: next(bindings))
    response, sent, _ = _run(tmp_path, monkeypatch, "allowed")
    assert response == {"unavailable": "native_command_control_fence_unavailable"}
    assert sent == {}


def test_inspection_delivers_the_staged_activity_without_spending(tmp_path, monkeypatch):
    _, sent, _ = _run(tmp_path, monkeypatch, "allowed", claim=False)
    assert sent == {"activities": ["PreToolUse"]}


def test_the_final_claimed_spend_sends_the_hooks_answer_by_time(tmp_path, monkeypatch):
    response, sent, expected_ms = _run(tmp_path, monkeypatch, "allowed")
    assert response["policy_action"] == "allow"
    assert sent["claim_saved_approval"] is True
    assert sent["final_review"]["approval_reuse_status"] == "accepted"
    assert sent["claimed_saved_allow_hash"] == "sha256:claimed"
    assert sent["spend_before_ms"] == pytest.approx(expected_ms, abs=100)
    assert sent["activities"] == ["PreToolUse"]


@pytest.mark.parametrize("event", ["PostToolUse", "UserPromptSubmit"])
def test_deferred_delivery_never_invents_a_pre_tool_activity(tmp_path, monkeypatch, event):
    response, sent, _ = _run(tmp_path, monkeypatch, "allowed", event=event)
    assert response["policy_action"] == "allow"
    assert "activities" not in sent


def test_a_late_final_spend_keeps_the_allow_once_for_the_retry(tmp_path, monkeypatch):
    response, _, _ = _run(tmp_path, monkeypatch, "pending")
    assert "native_review_approval_kept_for_retry" in str(response)
    assert response.get("policy_action") != "allow"


def test_a_final_spend_with_no_allow_left_is_unavailable(tmp_path, monkeypatch):
    response, _, _ = _run(tmp_path, monkeypatch, None)
    assert response == {"unavailable": "native_saved_approval_unavailable"}

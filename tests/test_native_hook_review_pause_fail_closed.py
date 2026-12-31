from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.hook_review import hook_fail_closed
from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review
from codex_plugin_scanner.guard.hook_review import hook_native_review_pause_selection as selection
from tests.hook_transport_support import bind_scalar


@pytest.mark.parametrize("expired", [False, True])
def test_invalid_or_expired_peek_fails_closed_before_spending(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, expired: bool
) -> None:
    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_args, **_kwargs: None)
    settle_calls: list[bool] = []
    now = 10.0
    clock = SimpleNamespace(monotonic=lambda: now, time=lambda: 100.0)
    monkeypatch.setattr(selection, "time", clock)

    def settle(*_args: object, **kwargs: object) -> str | None:
        nonlocal now
        settle_calls.append(kwargs.get("spend") is True)
        if expired:
            now = 12.0
            return None
        return "unknown"

    bind_scalar(monkeypatch, settle)
    monkeypatch.setattr(
        hook_fail_closed,
        "native_render_fail_closed_response",
        lambda *_args, **_kwargs: None,
    )

    def pause() -> dict[str, object]:
        return review.pause_native_pre_tool_for_approval(
            object(),
            harness="codex",
            payload={"tool_input": {"command": "make build"}},
            native_result={"minimum_action": "review", "policy_action": "review"},
            native_receipt=None,
            workspace=tmp_path,
            guard_home=tmp_path,
            deadline=11.0,
            review_evidence={
                "policy_binding_valid": True,
                "binding": "b",
                "token": "t",
                "once_only_reason": None,
                "payload_facts": {
                    "is_command": True,
                    "tool_name": "Bash",
                    "launch_target": "make build",
                    "artifact_id": "artifact",
                    "connector_candidate": False,
                    "receipt_only": False,
                    "package_review_reason": None,
                },
            },
        )

    if expired:
        with pytest.raises(TimeoutError, match="Native approval review deadline expired"):
            pause()
    else:
        assert pause() == {
            "policy_action": "block",
            "reason_code": "native_review_policy_binding_invalid",
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "HOL Guard could not bind this review to its native policy.",
            },
        }
    assert settle_calls == [False]

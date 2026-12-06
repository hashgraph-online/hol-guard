from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review


def test_unavailable_pause_plan_fails_closed_before_spending(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        review,
        "native_hook_facts",
        lambda *_args, **_kwargs: SimpleNamespace(
            command="make build", launch_target="make build", tool_name="Bash", artifact_id="artifact"
        ),
    )
    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_args, **_kwargs: None)
    settle_calls: list[bool] = []

    def settle(*_args: object, **kwargs: object) -> str | None:
        settle_calls.append(kwargs.get("spend") is True)
        return None

    monkeypatch.setattr(review, "native_review_settle", settle)
    monkeypatch.setattr(
        review,
        "native_hook_review_pause",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(review.NativeHookReviewPauseError("unavailable")),
    )
    monkeypatch.setattr(
        review,
        "native_render_fail_closed_verdict",
        lambda *_args, **_kwargs: {"decision": "deny", "policy_action": "block"},
    )

    response = review.pause_native_pre_tool_for_approval(
        object(),
        harness="codex",
        payload={"tool_input": {"command": "make build"}},
        native_result={"minimum_action": "review", "policy_action": "review"},
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path,
        review_evidence={"policy_binding_valid": True, "binding": "b", "token": "t", "once_only_reason": None},
    )

    assert response == {"decision": "deny", "policy_action": "block"}
    assert settle_calls == [False]

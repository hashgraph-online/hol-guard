"""A resident can select and settle a retry in one call."""

import time
from collections.abc import Mapping

import pytest

from codex_plugin_scanner.guard.native_hook_review_pause import (
    NativeHookReviewPauseError,
    NativeHookReviewReuseCompletionError,
    PausePlan,
    PausePreview,
    PauseSelection,
    native_hook_review_claimed_pause_preview,
    native_hook_review_pause_preview,
    terminal_review_selection,
)
from codex_plugin_scanner.guard.sqlite_tuning import sqlite_operation_deadline_monotonic


@pytest.mark.parametrize("peer", ["current", "older", "lost_reply"])
def test_terminal_selection_keeps_the_legacy_request_read_only(peer: str) -> None:
    observed: list[str] = []
    response = {"approval_reuse_status": "accepted"}
    deadline = time.monotonic() + 30

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: Mapping[str, object]) -> object:
            observed.append(method)
            assert action == "reuse"
            assert args["spend"] is False
            assert args["peek"] is True
            assert "spend_before_ms" not in args
            assert args["terminal_selection"] == terminal
            assert sqlite_operation_deadline_monotonic() == deadline
            if peer == "older":
                return {"reuse": "pending", "action": "reuse", "without_reuse": "queue"}
            if peer == "lost_reply":
                raise RuntimeError("resident reply lost")
            return {"reuse": "allowed", "action": "reuse", "response": response}

    terminal = terminal_review_selection(
        {"policy_action": "review"}, {"tool_name": "Bash", "tool_use_id": "call"}, None, 123
    )

    def preview():
        return native_hook_review_pause_preview(
            Store(),
            harness="codex",
            artifact_id="codex:bash",
            tool_name="Bash",
            launch_target="git status",
            workspace=None,
            identity="bound-identity",
            inputs={
                "saved_decision": False,
                "custom_response": False,
                "containment_receipt_only": False,
                "package_response": False,
            },
            terminal=terminal,
            deadline=deadline,
        )

    if peer == "lost_reply":
        with pytest.raises(NativeHookReviewReuseCompletionError):
            preview()
    elif peer == "older":
        assert preview() == PausePreview("pending", PausePlan("reuse", "queue"))
    else:
        assert preview() == PauseSelection("reuse", "allowed", response)
    assert observed == ["settle_native_review_reuse"]


@pytest.mark.parametrize("reply", [{"action": "reuse", "reuse": "blocked", "without_reuse": "queue"}, "allowed"])
def test_claimed_pause_preview_requires_a_native_plan(reply: object) -> None:
    inputs = dict.fromkeys(("saved_decision", "custom_response", "containment_receipt_only", "package_response"), False)

    class Store:
        def settle_claimed_native_review(self, **args: object) -> object:
            assert args["claim_saved_approval"] is False
            assert "spend_before_ms" not in args
            assert args["pause_plan"] == inputs
            assert args["claimed_approval_request_id"] == "approval-1"
            return reply

    def preview():
        return native_hook_review_claimed_pause_preview(
            Store(),
            harness="codex",
            artifact_id="codex:bash",
            tool_name="Bash",
            launch_target="git status",
            workspace=None,
            identity="bound-identity",
            claimed_saved_allow_hash="bound-identity",
            claimed_approval_request_id="approval-1",
            inputs=inputs,
        )

    if reply == "allowed":
        with pytest.raises(NativeHookReviewPauseError, match="native_hook_review_pause_unavailable"):
            preview()
    else:
        assert preview() == PausePreview("blocked", PausePlan("reuse", "queue"))

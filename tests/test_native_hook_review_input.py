from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_review_input as review_input_module
from codex_plugin_scanner.guard.native_hook_review_input import native_review_input


def test_review_input_preserves_the_resident_review_request_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        review_input_module,
        "_host_facts",
        lambda: {"tilde_home": "/tmp/home", "default_home": "/tmp/home", "cwd": "/tmp/workspace"},
    )
    review_input = native_review_input(
        "codex",
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}},
        {
            "result": {"reason": "Review this action.", "action": {"action_type": "shell_command"}},
            "native_receipt": None,
            "request_id": "req-1",
            "approval_center_url": "http://127.0.0.1:4781",
            "guard_home": "/tmp/guard",
            "review_binding": "binding",
            "exact_token": None,
            "once_only_reason": "review",
            "queue_group_id": None,
            "bound_bash": None,
        },
        workspace=Path("/tmp/workspace"),
        home_dir=Path("/tmp/home"),
    )
    assert review_input["harness"] == "codex"
    assert review_input["event_name"] == "PreToolUse"
    assert review_input["request_id"] == "req-1"
    assert review_input["host"] == {
        "tilde_home": "/tmp/home",
        "default_home": "/tmp/home",
        "cwd": "/tmp/workspace",
    }


def test_review_input_redacts_oversize_pass_through_output() -> None:
    review_input = native_review_input(
        "codex",
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "echo hi"},
            "tool_response": "x" * (4 * 1024 * 1024),
        },
        {
            "result": {"reason": "Review this action.", "action": {"action_type": "shell_command"}},
            "native_receipt": None,
            "request_id": "req-1",
            "approval_center_url": "http://127.0.0.1:4781",
            "guard_home": "/tmp/guard",
            "review_binding": "binding",
            "exact_token": None,
            "once_only_reason": "review",
            "queue_group_id": None,
            "bound_bash": None,
        },
        workspace=Path("/tmp/workspace"),
        home_dir=Path("/tmp/home"),
    )
    assert "[redacted]" in json.dumps(review_input["payload"])

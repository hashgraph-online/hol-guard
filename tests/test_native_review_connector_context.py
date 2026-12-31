"""A queued review carries the caller's environment only when the edge requests it."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_adapter
from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review


@pytest.mark.parametrize("candidate", [True, False])
def test_the_queue_receives_raw_input_for_the_residents_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, candidate: bool
) -> None:
    captured = {}

    class Store:
        def queue_native_review(self, _query, _now, *, review_input, **options):
            captured.update(review_input)
            assert "connector_lookup" not in options
            return {"request_id": "example-row"}

    monkeypatch.setenv("PATH", "/daemon/bin")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "lanectl status"},
        "guard_execution_environment": {"path": "/agent/bin"},
        "cwd": str(tmp_path),
    }
    row = review.queue_native_pre_tool_review(
        Store(),
        harness="codex",
        payload=payload,
        native_result={"reason_code": "native_command_review_required", "reason": "Needs review."},
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path / "guard",
        exact_token=None,
        review_binding="binding",
        approval_center_url="http://guard.example.test",
        connector_candidate=candidate,
    )

    assert row == {"request_id": "example-row"}
    assert ("connector_env" in captured) is candidate
    if candidate:
        assert captured["connector_env"]["PATH"] == "/daemon/bin"


def test_an_oversized_connector_environment_leaves_an_ordinary_queue_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limit = native_hook_adapter._MAX_REQUEST_BYTES
    # Exercise the frame limit without exceeding the Windows variable size limit.
    environment = {**os.environ, "PATH": "/daemon/bin", "EXAMPLE_OVERSIZED_VALUE": "a" * limit}
    monkeypatch.setattr(os, "environ", environment)
    ordinary = native_hook_adapter.native_review_input(
        "codex",
        {"tool_name": "Read"},
        {},
        workspace=tmp_path,
        home_dir=None,
        connector_candidate=True,
    )

    assert "connector_env" not in ordinary
    assert ordinary["path_env"] == "/daemon/bin"
    assert ordinary["harness"] == "codex"


def test_compact_review_keeps_nested_inputs_and_never_restores_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limit = native_hook_adapter._MAX_REQUEST_BYTES
    monkeypatch.setenv("PATH", "/daemon/bin")
    payload = {"stdout": "x" * limit, "tool_input": {"stdout": "required"}}
    facts = native_hook_adapter.native_review_input(
        "codex", payload, {}, workspace=None, home_dir=None, connector_candidate=True
    )
    assert "connector_env" not in facts
    assert facts["payload"] == ["d", "stdout", "[redacted]", "tool_input", ["d", "stdout", "required"]]
    with pytest.raises(native_hook_adapter.NativeHookAdapterError, match="request_too_large"):
        native_hook_adapter.native_review_input(
            "codex", {"tool_input": payload}, {}, workspace=None, home_dir=None, connector_candidate=True
        )

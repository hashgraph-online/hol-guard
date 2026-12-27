"""The packaged worker contract remains usable after both renderers fail."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_hook_availability
from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage


def test_offline_denials_need_no_further_event_or_render_requests(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(outage, "native_unavailable_event_response", lambda *_a, **_k: None)
    monkeypatch.setattr(outage, "standalone_unavailable_event", lambda *_a, **_k: None)
    unexpected = Mock(side_effect=AssertionError("both renderers already failed"))
    monkeypatch.setattr(native_hook_availability, "_native_availability", unexpected)
    monkeypatch.setattr(native_hook_availability, "native_render_fail_closed_response", unexpected)
    worker = Mock()

    def offline(event: str, harness: str):
        return outage.unavailable_event_response(
            worker, payload={"event": event}, harness=harness, guard_home=tmp_path, workspace=None, deadline=None
        )

    for alias in ("beforeShellExecution", "before_mcp_execution", "pre-tool-call"):
        denial = offline(alias, "codex")
        assert denial["reason_code"] == "native_pre_tool_unavailable"
        specific = denial["hookSpecificOutput"]
        assert isinstance(specific, dict) and specific["permissionDecision"] == "deny"
    assert offline("prompt", "claude-code")["decision"] == "block"
    assert not worker.mock_calls
    unexpected.assert_not_called()


@pytest.mark.parametrize(
    ("event", "stamps", "writes"),
    [
        ("PostToolUseFailure", {}, 1),
        ("PreToolUse", {}, 0),
        ("PostToolUse", {"post_tool_activity_pending": False}, 0),
        ("PostToolUse", {"post_tool_activity_pending": True}, 1),
        ("PostToolUse", {"activity_recorded": True}, 0),
        ("PostToolUse", {"activity_recorded": True, "post_tool_activity_pending": True}, 0),
    ],
)
def test_outage_activity_is_submitted_at_most_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, event: str, stamps: dict[str, bool], writes: int
) -> None:
    worker = Mock()
    reply = {"event_name": event, "response": {}, "structured_outage_response": {}, **stamps}
    monkeypatch.setattr(outage, "native_unavailable_event_response", lambda *_a, **_k: reply)
    outage.unavailable_event_response(
        worker, payload={"event": event}, harness="pi", guard_home=tmp_path, workspace=None, deadline=None
    )
    assert worker._record_post_tool_activity.call_count == writes

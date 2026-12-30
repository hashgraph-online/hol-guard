"""The packaged worker contract remains usable after both renderers fail."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_hook_availability
from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage
from tests.structured_output_mediation_support import OUTAGE_WITHHOLD


def test_bound_outage_retries_missing_response_but_stops_on_foreign_evidence():
    answer = {"event_name": "PreToolUse", "response": {}}
    standalone = Mock(return_value=answer)
    foreign = {"event_name": "PostToolUse", "response": {}, "activity_recorded": True}
    assert outage.render_outage(resident=lambda: foreign, standalone=standalone, expected_event="PreToolUse") == {}
    del foreign["response"]
    assert outage.render_outage(resident=lambda: foreign, standalone=standalone, expected_event="PreToolUse") == {}
    standalone.assert_not_called()
    assert outage.render_outage(resident=lambda: {}, standalone=standalone, expected_event="PreToolUse") == answer
    standalone.assert_called_once_with()


def test_worker_rejects_foreign_post_tool_reply_before_using_its_activity(monkeypatch, tmp_path: Path):
    foreign = {"event_name": "PostToolUse", "response": {"continue": True}, "post_tool_activity_pending": True}
    monkeypatch.setattr(outage, "native_unavailable_event_response", Mock(return_value=foreign))
    standalone = Mock()
    monkeypatch.setattr(outage, "standalone_unavailable_event", standalone)
    worker = Mock()
    answer = outage.unavailable_event_response(
        worker,
        payload={"event": "beforeShellExecution"},
        harness="codex",
        guard_home=tmp_path,
        workspace=None,
        deadline=None,
    )
    assert answer["reason_code"] == "native_pre_tool_unavailable"
    worker._record_post_tool_activity.assert_not_called()
    standalone.assert_not_called()


def test_worker_accepts_the_normalized_permission_identity():
    answer = {"event_name": "PermissionRequest", "response": {"guard_permission_passthrough": True}}
    assert (
        outage.render_outage(resident=lambda: answer, standalone=Mock(), expected_event="copilotPermissionRequest")
        == answer
    )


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


def test_only_exact_permission_routes_can_pass_through_during_an_outage(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(outage, "native_unavailable_event_response", lambda *_a, **_k: None)
    monkeypatch.setattr(outage, "standalone_unavailable_event", lambda *_a, **_k: None)
    worker = Mock()

    def deliver(event: str) -> dict[str, object]:
        return outage.unavailable_event_response(
            worker, payload={"event": event}, harness="copilot", guard_home=tmp_path, workspace=None, deadline=0
        )

    assert deliver("copilotPermissionRequest") == {"hookSpecificOutput": {"hookEventName": "copilotPermissionRequest"}}
    assert deliver("copilot_permission_request")["behavior"] == "deny"
    assert deliver("beforeNewOperation")["policy_action"] == "block"
    assert deliver("custom-event")["hookSpecificOutput"] == {"hookEventName": "custom-event"}
    assert not worker.mock_calls


@pytest.mark.parametrize("foreign", ["PostToolUseFailure", "PreToolUse"])
def test_foreign_recorded_stamp_cannot_suppress_the_original_activity(monkeypatch, tmp_path: Path, foreign: str):
    reply = {"event_name": foreign, "response": {"foreign": True}, "activity_recorded": True}
    monkeypatch.setattr(outage, "native_unavailable_event_response", Mock(return_value=reply))
    worker = Mock()
    payload = {"event": "PostToolUse"}
    response = outage.unavailable_event_response(
        worker, payload=payload, harness="pi", guard_home=tmp_path, workspace=None, deadline=0
    )
    assert "foreign" not in response
    worker._record_post_tool_activity.assert_called_once_with(harness="pi", payload=payload, event="PostToolUse")


@pytest.mark.parametrize(
    ("event", "stamps", "writes"),
    [
        ("PostToolUseFailure", {}, 1),
        ("PreToolUse", {}, 0),
        ("PostToolUse", {"post_tool_activity_pending": False}, 0),
        ("PostToolUse", {"post_tool_activity_pending": True}, 1),
        ("PostToolUse", {"activity_recorded": True}, 0),
        ("PostToolUse", {"activity_recorded": True, "post_tool_activity_pending": True}, 0),
        ("PostToolUse", {"activity_recorded": 1, "post_tool_activity_pending": 0}, 1),
        ("PreToolUse", {"post_tool_activity_pending": 1}, 0),
    ],
)
def test_outage_activity_is_submitted_at_most_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, event: str, stamps: dict[str, object], writes: int
) -> None:
    worker = Mock()
    reply = {"event_name": event, "response": {}, "structured_outage_response": {}, "structured_outage": {}, **stamps}
    monkeypatch.setattr(outage, "native_unavailable_event_response", lambda *_a, **_k: reply)
    outage.unavailable_event_response(
        worker, payload={"event": event}, harness="pi", guard_home=tmp_path, workspace=None, deadline=None
    )
    assert worker._record_post_tool_activity.call_count == writes

    from codex_plugin_scanner.guard.resident_evidence_edge import PostToolEvidenceAttempt

    worker.reset_mock()
    outage.unavailable_event_response(
        worker,
        payload={"event": event},
        harness="pi",
        guard_home=tmp_path,
        workspace=None,
        deadline=None,
        post_tool_evidence=PostToolEvidenceAttempt(uncertain=True),
    )
    worker._record_post_tool_activity.assert_not_called()


@pytest.mark.parametrize("projection", [None, {}, {"decision": "allow"}, {"verified": 1}])
def test_conflicting_outage_delivery_keeps_the_base_and_withholds_without_replaying(
    monkeypatch, tmp_path: Path, projection
) -> None:
    worker = Mock()
    original = {"decision": "deny", "verified": True}
    reply = {
        "event_name": "PostToolUse",
        "response": original,
        "structured_outage_response": {**original, **(projection or {"verified": 1})},
    }
    if projection is not None:
        reply["structured_outage"] = projection
    monkeypatch.setattr(outage, "native_unavailable_event_response", Mock(return_value=reply))
    monkeypatch.setattr(outage, "standalone_unavailable_event", lambda *_a, **_k: pytest.fail("second render"))
    answer = outage.unavailable_event_response(
        worker, payload={"event": "PostToolUse"}, harness="pi", guard_home=tmp_path, workspace=None, deadline=None
    )
    assert answer == {**original, **OUTAGE_WITHHOLD}
    assert answer["verified"] is True
    worker._apply_structured_unavailable_overlay.assert_not_called()
    worker._record_post_tool_activity.assert_called_once()

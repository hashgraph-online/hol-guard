"""Daemon availability routes preserve managed structured withholding."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_hook_render
from codex_plugin_scanner.guard.hook_review import (
    hook_worker,
    hook_worker_native,
    hook_worker_native_evidence,
    hook_worker_unavailable,
)
from codex_plugin_scanner.guard.store import GuardStore


def _mediation(response: dict[str, object]) -> dict[str, object]:
    value = response["structured_content_mediation"]
    assert isinstance(value, dict)
    return value


@pytest.mark.parametrize("harness", ["pi", "omp"])
@pytest.mark.parametrize("required", [False, True])
def test_daemon_unavailable_routes_withhold_only_required_structured_content(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    harness: str,
    required: bool,
) -> None:
    guard_home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    worker = hook_worker.HookWorker(store=GuardStore(guard_home))

    def render(kind, adapter, params, **_transport):
        assert kind == "structured_outage"
        assert adapter == harness
        assert params == {"event_name": "PostToolUse", "workspace": str(workspace)}
        overlay = hook_worker_unavailable.withhold_structured_destination({}) if required else {}
        return "document", overlay, "active" if required else "absent_config_checked"

    # Exercise the separate projection with an older resident's reply shape.
    monkeypatch.setattr(
        hook_worker_native_evidence,
        "native_unavailable_event_response",
        lambda *_args, **_kwargs: {"event_name": "PostToolUse", "response": {"decision": "allow"}},
    )
    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", render)
    # Pin the native edge as unavailable so the result is independent of any
    # runtime binary installed on the machine running the test.
    monkeypatch.setattr(worker, "_review_raw_hook_native", lambda **_: None)
    monkeypatch.setattr(
        worker, "_record_native_decision_receipt", lambda _: pytest.fail("unavailable edge returned a receipt")
    )
    try:
        result = worker.review_http_payload(
            payload={
                "hook_event_name": "PostToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "note.json"},
                "tool_response": [{"type": "text", "text": '{"note":"synthetic"}'}],
                "structured_output_json": '{"note":"synthetic"}',
            },
            params={},
            default_harness=harness,
            guard_home=guard_home,
            home_dir=tmp_path,
            workspace=workspace,
        )
    finally:
        worker.close()
    assert result["decision"] == "allow"
    if required:
        mediation = _mediation(result)
        assert mediation["action"] == "withhold"
        assert mediation["reason_code"] == "structured_native_edge_unavailable"
        assert not mediation.get("native_decision_id")
    else:
        assert "structured_content_mediation" not in result


@pytest.mark.parametrize("resident_replied", [False, True])
def test_unavailable_event_renders_read_only_and_hands_off_activity_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    resident_replied: bool,
) -> None:
    recorded: list[dict[str, object]] = []

    class StubWorker:
        def _apply_structured_unavailable_overlay(self, response, **_kwargs):
            return response

        def _record_post_tool_activity(self, **kwargs):
            recorded.append(kwargs)

    native = {
        "event_name": "PostToolUse",
        "response": {"decision": "allow"},
        "activity_recorded": False,
        "post_tool_activity_pending": True,
    }

    def render(*_args, record_post_tool_activity, **_kwargs):
        assert record_post_tool_activity is False
        return native if resident_replied else None

    monkeypatch.setattr(hook_worker_unavailable, "native_unavailable_event_response", render)
    monkeypatch.setattr(hook_worker_unavailable, "standalone_unavailable_event", lambda *_a, **_k: native)
    payload: dict[str, object] = {"hook_event_name": "post_toolcall"}
    result = hook_worker_unavailable.unavailable_event_response(
        Mock(spec=hook_worker.HookWorker, wraps=StubWorker()),
        payload=payload,
        harness="pi",
        guard_home=tmp_path,
        workspace=None,
        deadline=None,
    )
    assert result == {"decision": "allow"}
    assert recorded == [{"harness": "pi", "payload": payload, "event": "PostToolUse"}]


def test_unavailable_event_uses_standalone_rust_without_sending_tool_contents(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

    def standalone(feature, command, request, *, deadline, **_transport):
        assert feature == "native-hook-unavailable-structured-outage-v1"
        assert command == "hook-unavailable-event"
        assert request == {
            "harness": "claude-code",
            "payload": {"hookEventName": "PermissionRequestV2"},
            "include_structured_outage": True,
        }
        assert deadline == 12.0
        return {
            "event_name": "PermissionRequest",
            "response": {"guard_permission_passthrough": True},
            "activity_recorded": False,
        }

    class StubWorker:
        def _apply_structured_unavailable_overlay(self, response, **_kwargs):
            return response

    monkeypatch.setattr(hook_worker_unavailable, "native_unavailable_event_response", lambda *_a, **_k: None)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_availability.monotonic", lambda: 11.5)
    monkeypatch.setattr(runtime_request, "runtime_answer", standalone)
    assert hook_worker_unavailable.unavailable_event_response(
        Mock(spec=hook_worker.HookWorker, wraps=StubWorker()),
        payload={"hookEventName": "PermissionRequestV2", "tool_input": {"text": "fixture"}},
        harness="claude-code",
        guard_home=tmp_path,
        workspace=None,
        deadline=12.0,
    ) == {"guard_permission_passthrough": True}


@pytest.mark.parametrize(
    ("event", "already_recorded", "expected_handoffs"),
    [
        ("PostToolUse", False, 1),
        ("PostToolUseFailure", False, 1),
        ("PreToolUse", False, 0),
        ("PostToolUse", True, 0),
    ],
)
def test_earlier_resident_uses_packaged_activity_without_replacing_its_response(
    monkeypatch, tmp_path, event, already_recorded, expected_handoffs
):
    recorded = []

    class Worker:
        def _record_post_tool_activity(self, **kwargs):
            recorded.append(kwargs)

        def _apply_structured_unavailable_overlay(self, response, **_kwargs):
            return response

    resident = {"decision": "allow", "structured_content_mediation": "resident"}
    monkeypatch.setattr(hook_worker_unavailable, "monotonic", lambda: 11.98)
    monkeypatch.setattr(
        hook_worker_unavailable,
        "native_unavailable_event_response",
        lambda *_a, **_k: {"event_name": event, "response": resident, "activity_recorded": already_recorded},
    )

    def bundled(*args, **kwargs):
        pytest.fail("a settled resident answer must not trigger another render")

    monkeypatch.setattr(hook_worker_unavailable, "standalone_unavailable_event", bundled)
    payload: dict[str, object] = {"event": event}
    response = hook_worker_unavailable.unavailable_event_response(
        Mock(spec=hook_worker.HookWorker, wraps=Worker()),
        payload=payload,
        harness="pi",
        guard_home=tmp_path,
        workspace=None,
        deadline=12.0,
    )
    assert response == resident
    assert recorded == [{"harness": "pi", "payload": payload, "event": event}] * expected_handoffs


@pytest.mark.parametrize(
    ("harness", "event"),
    [(" Claude_Code ", "PermissionRequest"), ("copilot", "copilotPermissionRequest"), ("codex", "PermissionRequest")],
)
def test_offline_permission_reply_is_isolated(monkeypatch, tmp_path, harness, event):
    monkeypatch.setattr(hook_worker_unavailable, "native_unavailable_event_response", lambda *_a, **_k: None)
    monkeypatch.setattr(hook_worker_unavailable, "standalone_unavailable_event", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_availability._native_availability", lambda *a, **k: None
    )

    def offline():
        return hook_worker_unavailable.unavailable_event_response(
            Mock(spec=hook_worker.HookWorker, wraps=SimpleNamespace()),
            payload={"event": event},
            harness=harness,
            guard_home=tmp_path,
            workspace=None,
            deadline=None,
        )

    first = offline()
    specific = first["hookSpecificOutput"]
    assert isinstance(specific, dict)
    specific["hookEventName"] = "changed"
    expected: dict[str, object] = {"hookSpecificOutput": {"hookEventName": event}}
    if harness == " Claude_Code ":
        expected["guard_permission_passthrough"] = True
    assert offline() == expected


def test_offline_worker_uses_native_aliases(monkeypatch, tmp_path):
    monkeypatch.setattr(hook_worker_unavailable, "native_unavailable_event_response", lambda *_a, **_k: None)
    monkeypatch.setattr(hook_worker_unavailable, "standalone_unavailable_event", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_availability._native_availability", lambda *a, **k: None
    )
    monkeypatch.setattr(native_hook_render, "native_render_cli", lambda *a, **k: None)
    recorded = []

    class Worker:
        def _record_post_tool_activity(self, **kwargs):
            recorded.append(kwargs["event"])

        def _apply_structured_unavailable_overlay(self, response, **kwargs):
            return hook_worker_unavailable.structured_outage_overlay(
                harness=kwargs["harness"], event_name=kwargs["event_name"], guard_home=tmp_path, deadline=0
            )

    def offline(event, harness, deadline=None):
        return hook_worker_unavailable.unavailable_event_response(
            Mock(spec=hook_worker.HookWorker, wraps=Worker()),
            payload={"event": event},
            harness=harness,
            guard_home=tmp_path,
            workspace=None,
            deadline=deadline,
        )

    assert offline("PermissionRequestV2", "claude-code")["guard_permission_passthrough"] is True
    assert offline("post_toolcall", "oh-my-pi") == hook_worker_unavailable.withhold_structured_destination({})
    expired = offline("post_toolcall", "oh-my-pi", deadline=0)
    assert expired["hookSpecificOutput"] == {"hookEventName": "PostToolUse"}
    assert _mediation(expired)["action"] == "withhold"
    assert recorded == ["PostToolUse", "PostToolUse"]


def test_structured_outage_overlay_passes_workspace_to_native(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[dict[str, object]] = []

    def render(kind, harness, params, **_kwargs):
        seen.append({"kind": kind, "harness": harness, "params": params})
        return "document", {}, "absent_config_checked"

    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", render)
    overlay = hook_worker_unavailable.structured_outage_overlay(
        harness="pi",
        event_name="PostToolUse",
        guard_home=tmp_path,
        deadline=None,
        workspace=tmp_path / "project",
    )
    assert overlay == {}
    assert seen == [
        {
            "kind": "structured_outage",
            "harness": "pi",
            "params": {"event_name": "PostToolUse", "workspace": str(tmp_path / "project")},
        }
    ]


@pytest.mark.parametrize("has_workspace", [False, True])
def test_structured_outage_withholds_unverified_legacy_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, has_workspace: bool
) -> None:
    monkeypatch.setattr(
        hook_worker_unavailable,
        "native_render_cli",
        lambda *_args, **_kwargs: ("document", {}, "absent"),
    )
    overlay = hook_worker_unavailable.structured_outage_overlay(
        harness="pi",
        event_name="PostToolUse",
        guard_home=tmp_path,
        deadline=None,
        workspace=tmp_path if has_workspace else None,
    )
    assert _mediation(overlay)["action"] == "withhold"


@pytest.mark.parametrize("expired", [False, True])
def test_positive_legacy_overlay_cannot_replace_the_decision(monkeypatch, tmp_path, expired):
    clock = iter([0.0, float(expired)])
    monkeypatch.setattr(hook_worker_unavailable, "monotonic", lambda: next(clock))
    result = hook_worker_unavailable.structured_outage_overlay(
        harness="pi",
        event_name="PostToolUse",
        guard_home=tmp_path,
        deadline=1.0,
        projection={"decision": "allow", "structured_content_mediation": {"action": "pass"}},
    )
    assert set(result) == {"structured_content_mediation"}
    assert _mediation(result)["action"] == "withhold"


def test_structured_outage_keeps_the_deadline_on_a_late_checked_reply(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    clock = iter([0.0, 1.0])
    monkeypatch.setattr(hook_worker_unavailable, "monotonic", lambda: next(clock))

    def render(_kind, _harness, _params, *, deadline, **_kwargs):
        assert deadline == 1.0
        return "document", {}, "absent_config_checked"

    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", render)
    overlay = hook_worker_unavailable.structured_outage_overlay(
        harness="pi",
        event_name="PostToolUse",
        guard_home=tmp_path,
        deadline=1.0,
        workspace=tmp_path,
    )
    assert _mediation(overlay)["action"] == "withhold"


@pytest.mark.parametrize("required", [False, True])
@pytest.mark.parametrize("route", ["unknown", "known", "different_event", "older_peer"])
def test_unavailable_event_reuses_resident_structured_outage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, required: bool, route: str
) -> None:
    withhold = hook_worker_unavailable.withhold_structured_destination({})
    worker = hook_worker.HookWorker(store=GuardStore(tmp_path))
    overlay = withhold if required else {}
    legacy_projection = route in {"different_event", "older_peer"}
    follow_up_events = []

    def render(kind, harness, params, **_transport):
        assert (kind, harness) == ("unavailable_event", "pi")
        assert params["include_structured_outage"] is True
        assert params["record_post_tool_activity"] is False
        document: dict[str, object] = {
            "event_name": "PreToolUse" if route == "different_event" else "PostToolUse",
            "response": {"decision": "deny" if route == "different_event" else "allow"},
            "activity_recorded": True,
        }
        if route == "different_event":
            document["structured_outage"] = {} if required else withhold
        elif route != "older_peer":
            document["structured_outage"] = overlay
        return "document", document

    def follow_up(kind, harness, params, **_transport):
        assert legacy_projection
        assert (kind, harness) == ("structured_outage", "pi")
        follow_up_events.append(params["event_name"])
        return "document", overlay

    monkeypatch.setattr(native_hook_render, "native_render_cli", render)
    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", follow_up)
    payload: dict[str, object] = {"hook_event_name": "post_toolcall"}
    try:
        if route == "unknown":
            response = hook_worker_unavailable.unavailable_event_response(
                worker, payload=payload, harness="pi", guard_home=tmp_path, workspace=None, deadline=None
            )
        else:
            monkeypatch.setattr(hook_worker_native, "dispatch_native_review", lambda *_args, **_kwargs: (None, False))
            response, confirmed = worker._review_native_edge_with_snapshot(
                payload=payload,
                harness="pi",
                event_name="PostToolUse",
                default_harness="pi",
                home_dir=tmp_path,
                guard_home=tmp_path,
                workspace=None,
                deadline=None,
                policy_snapshot=None,
                recording_only=False,
            )
            assert confirmed is False
    finally:
        worker.close()
    expected = (
        {"policy_action": "allow", "reason_code": "native_post_tool_unavailable"} if route == "different_event" else {}
    )
    assert response == {"decision": "allow", **expected, **overlay}
    assert follow_up_events == (["PostToolUse"] if legacy_projection else [])

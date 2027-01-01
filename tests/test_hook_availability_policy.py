"""Fail-closed hook responses when native review cannot complete."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_hook_render import (
    availability_harness_response,
)


@pytest.mark.parametrize("value", [True, False, None, 0, 1, "true"])
def test_posture_queries_require_opposite_explicit_answers(monkeypatch: pytest.MonkeyPatch, value: object) -> None:
    from codex_plugin_scanner.guard import native_hook_render as render

    calls = []

    def answer(kind, harness, params, **kwargs):
        calls.append((kind, harness, params))
        return "document", {"value": value}

    monkeypatch.setattr(render, "native_render_cli", answer)
    payload = {"artifacts": [], "other": "omit"}
    binding = {"mode": "observe"}
    assert render.native_posture_granted("approval", payload, "cursor") is (value is False)
    assert render.native_posture_granted("recording", binding, "cursor") is (value is True)
    assert calls == [
        ("terminal_policy_action", "cursor", {"evaluation": {"artifacts": []}}),
        ("binding_recording_only", "codex", {"binding": binding, "harness": "cursor"}),
    ]


def test_availability_denies_inspection_and_high_impact_without_review(tmp_path: Path) -> None:
    allow = availability_harness_response(
        harness="cursor",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        reason="native unavailable",
    )
    assert allow["reason_code"] == "native_pre_tool_unavailable"
    assert allow["policy_action"] == "block"
    assert isinstance(allow["hookSpecificOutput"], dict)
    assert allow["hookSpecificOutput"]["permissionDecision"] == "deny"
    deny = availability_harness_response(
        harness="cursor",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        reason="native unavailable",
    )
    assert deny["reason_code"] == "native_pre_tool_unavailable"
    assert deny["policy_action"] == "block"
    output = deny["hookSpecificOutput"]
    assert isinstance(output, dict)
    assert output["permissionDecision"] == "deny"


def test_runtime_availability_reuses_the_rust_answer(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    calls: list[object] = []

    def answer(*_args: object, **_kwargs: object) -> dict[str, object]:
        calls.append(None)
        return {"event_name": "CacheProbe", "pauses": False, "permission_request": False}

    monkeypatch.setattr("codex_plugin_scanner.guard.mdm.runtime_request.runtime_answer", answer)
    policy._RUNTIME_AVAILABILITY_CACHE.clear()
    assert policy._runtime_availability({"event": "CacheProbe"}) == {
        "event_name": "CacheProbe",
        "pauses": False,
        "permission_request": False,
    }
    assert policy._runtime_availability({"event": "CacheProbe"}) == {
        "event_name": "CacheProbe",
        "pauses": False,
        "permission_request": False,
    }
    assert len(calls) == 1
    policy._RUNTIME_AVAILABILITY_CACHE.clear()


def _dispatch_metadata(harness, **fields):
    return {
        "default": harness,
        "harness": harness,
        "event": None,
        "route": None,
        "uncertain": False,
        "claim": True,
        **fields,
    }


def _dispatch_reply(harness, event, route):
    return {"harness": harness, "event": event, "route": route, "call": "review", "claim": True}


@pytest.mark.parametrize(
    ("event", "route"),
    [("copilotPermissionRequest", "permission_passthrough"), (None, "permission_passthrough"), (None, None)],
)
def test_worker_event_route_projects_only_routing_metadata(
    event: str | None, route: str | None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    def project(_driver, limit, frame, _respond, **_transport):
        request = frame["library"]
        assert request == {
            "event": "copilotPermissionRequest",
            "worker_dispatch": _dispatch_metadata("copilot", tool_name="Read"),
        }
        assert limit == 123.1
        if route is None:
            return {"event_name": "PermissionRequest"}
        return _dispatch_reply("copilot", event, route)

    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.driver_exchange", project)
    plan = policy.native_worker_dispatch(
        home_dir=tmp_path,
        workspace=None,
        binding=lambda: None,
        payload={
            "event": "copilotPermissionRequest",
            "tool_name": "Read",
            "tool_input": {"path": "sample.txt"},
            "tool_response": "output",
        },
        default="copilot",
        harness="copilot",
        event=None,
        guard_home=tmp_path,
        deadline=123.0,
    )
    assert (plan.get("event"), plan.get("route"), plan.get("response")) == (
        (event, route, None) if event is not None else (None, None, None)
    )


@pytest.mark.parametrize(
    ("tool_name", "forwarded"),
    [(" " * 4096 + "AskUserQuestion", "AskUserQuestion"), ("x" * 4097, None)],
)
def test_worker_event_route_omits_oversized_tool_names_but_preserves_routing(
    tool_name: str, forwarded: str | None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    def project(_driver, _limit, frame, _respond, **_transport):
        request = frame["library"]
        if forwarded is None:
            assert request == {
                "hook_event_name": "PostToolUse",
                "worker_dispatch": _dispatch_metadata("claude-code"),
            }
            return _dispatch_reply("claude-code", "PostToolUse", "hook_review")
        assert request["worker_dispatch"] == _dispatch_metadata("claude-code", tool_name=forwarded)
        return _dispatch_reply("claude-code", "PostToolUse", "claude_question")

    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.driver_exchange", project)
    plan = policy.native_worker_dispatch(
        home_dir=tmp_path,
        workspace=None,
        binding=lambda: None,
        payload={"hook_event_name": "PostToolUse", "tool_name": tool_name},
        default="claude-code",
        harness="claude-code",
        event=None,
        guard_home=tmp_path,
        deadline=None,
    )
    assert (plan.get("event"), plan.get("route"), plan.get("response")) == (
        "PostToolUse",
        "hook_review" if forwarded is None else "claude_question",
        None,
    )


@pytest.mark.parametrize("standalone_route", ["permission_passthrough", None])
def test_worker_route_uses_local_rust_when_older_resident_only_supplies_event(
    standalone_route: str | None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_render.native_hook_availability",
        lambda *_args, **_kwargs: {"event_name": "PermissionRequest"},
    )

    def standalone(_driver, limit, frame, _respond, **_transport):
        request = frame["library"]
        assert request == {
            "event": "copilotPermissionRequest",
            "worker_dispatch": _dispatch_metadata("copilot"),
        }
        assert limit == 123.1
        if standalone_route is None:
            return {"event_name": "PermissionRequest"}
        return _dispatch_reply("copilot", "copilotPermissionRequest", standalone_route)

    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.driver_exchange", standalone)
    plan = policy.native_worker_dispatch(
        home_dir=tmp_path,
        workspace=None,
        binding=lambda: None,
        payload={"event": "copilotPermissionRequest"},
        default="copilot",
        harness="copilot",
        event=None,
        guard_home=tmp_path,
        deadline=123.0,
    )
    assert (plan.get("event"), plan.get("route"), plan.get("response")) == (
        ("copilotPermissionRequest", standalone_route, None) if standalone_route is not None else (None, None, None)
    )


@pytest.mark.parametrize("harness", ["Claude_Code", None])
@pytest.mark.parametrize("decoded", [False, True])
def test_legacy_runtime_harness_uses_installed_rust_for_an_older_resident(
    harness: str | None, decoded: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_render.native_hook_availability",
        lambda *_args, **_kwargs: {"event_name": "PreToolUse"},
    )

    def runtime_answer(feature, command, request, **kwargs):
        assert feature == "native-hook-availability-v1"
        assert command == "hook-availability"
        assert request == (
            {"runtime_harness_values": ["Claude_Code"]}
            if decoded
            else {"runtime_harness_query": "runtime-harness=Claude_Code"}
        )
        assert kwargs["deadline"] == 123.0
        return {"runtime_harness": harness}

    monkeypatch.setattr("codex_plugin_scanner.guard.mdm.runtime_request.runtime_answer", runtime_answer)
    if decoded:
        result = policy._native_availability(
            {"runtime_harness_values": ["Claude_Code"]}, guard_home=tmp_path, deadline=123.0
        )
    else:
        result = policy.native_runtime_harness_query("runtime-harness=Claude_Code", guard_home=tmp_path, deadline=123.0)
    assert result == {"runtime_harness": harness}


def test_availability_response_uses_the_native_renderer(monkeypatch, tmp_path: Path) -> None:
    calls: list[dict[str, object]] = []

    def render(kind: str, harness: str, params: dict[str, object], **kwargs: object):
        calls.append({"kind": kind, "harness": harness, "params": params, **kwargs})
        return "document", {"policy_action": "block", "reason_code": "native_pre_tool_unavailable"}

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_render.native_render_cli", render)
    response = availability_harness_response(
        harness="cursor",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        reason="Native review unavailable.",
        guard_home=tmp_path,
        deadline=12.0,
    )
    assert response["policy_action"] == "block"
    assert calls == [
        {
            "kind": "availability_response",
            "harness": "cursor",
            "params": {
                "event_name": "PreToolUse",
                "reason": "Native review unavailable.",
                "reason_code": "native_pre_tool_unavailable",
                "prompt_reason": None,
            },
            "guard_home": tmp_path,
            "deadline": 12.0,
        }
    ]


def test_availability_response_does_not_retry_native_outage_render(monkeypatch, tmp_path: Path) -> None:
    calls: list[object] = []

    def render(*args: object, **kwargs: object):
        calls.append((args, kwargs))
        return None

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_render.native_render_cli", render)
    response = availability_harness_response(
        harness="cursor",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        reason="Native review unavailable.",
        guard_home=tmp_path,
        deadline=12.0,
    )
    assert response["policy_action"] == "block"
    assert len(calls) == 1


def test_unavailable_event_response_is_decoded_from_native_projection(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.native_hook_render import native_unavailable_event_response

    calls: list[dict[str, object]] = []

    def render(kind: str, harness: str, params: dict[str, object], **kwargs: object):
        calls.append({"kind": kind, "harness": harness, "params": params, **kwargs})
        return "document", {
            "event_name": "PostToolUse",
            "response": {"decision": "allow"},
            "activity_recorded": True,
            "post_tool_activity_pending": False,
        }

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_render.native_render_cli", render)
    answer = native_unavailable_event_response(
        "unavailable_event",
        "pi",
        payload={"hook_event_name": "post_toolcall"},
        guard_home=tmp_path,
        deadline=12.0,
        record_post_tool_activity=True,
    )
    assert answer == {
        "event_name": "PostToolUse",
        "response": {"decision": "allow"},
        "activity_recorded": True,
        "post_tool_activity_pending": False,
    }
    assert calls == [
        {
            "kind": "unavailable_event",
            "harness": "pi",
            "params": {
                "payload": {"hook_event_name": "post_toolcall"},
                "record_post_tool_activity": True,
            },
            "guard_home": tmp_path,
            "deadline": 12.0,
        }
    ]


def test_unavailable_event_response_can_request_native_pre_tool_activity(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.native_hook_render import native_unavailable_event_response

    calls: list[dict[str, object]] = []

    def render(kind: str, harness: str, params: dict[str, object], **kwargs: object):
        calls.append({"kind": kind, "harness": harness, "params": params, **kwargs})
        return "document", {
            "event_name": "PreToolUse",
            "response": {"policy_action": "block"},
            "activity_recorded": True,
        }

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_render.native_render_cli", render)
    answer = native_unavailable_event_response(
        "unavailable_event",
        "codex",
        payload={"hook_event_name": "beforeShellExecution"},
        guard_home=tmp_path,
        deadline=12.0,
        record_pre_tool_activity=True,
    )
    assert answer is not None and answer["activity_recorded"] is True
    assert isinstance(calls[0]["params"], dict)
    assert calls[0]["params"]["record_pre_tool_activity"] is True


def test_unavailable_event_response_can_request_rust_watch_continue(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.native_hook_render import native_unavailable_event_response

    calls: list[dict[str, object]] = []

    def render(kind: str, harness: str, params: dict[str, object], **kwargs: object):
        calls.append({"kind": kind, "harness": harness, "params": params, **kwargs})
        return "document", {
            "event_name": "PreToolUse",
            "response": {"decision": "allow", "policy_action": "warn"},
            "watch_continue": True,
            "activity_recorded": False,
        }

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_render.native_render_cli", render)
    answer = native_unavailable_event_response(
        "unavailable_event",
        "pi",
        payload={"hook_event_name": "PreToolUse"},
        guard_home=tmp_path,
        watch_continue=True,
    )
    assert answer is not None and answer["watch_continue"] is True
    assert isinstance(calls[0]["params"], dict)
    assert calls[0]["params"]["watch_continue"] is True

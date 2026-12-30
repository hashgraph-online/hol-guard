"""Harness responses when trusted native review is unavailable."""

from pathlib import Path

from codex_plugin_scanner.guard.native_hook_render import (
    availability_harness_response,
    canonical_hook_event_name,
)


def test_recording_only_pre_tool_outage_still_denies() -> None:
    for harness, reason_code in (
        ("codex", "daemon_hook_queue_capacity"),
        ("grok", "native_hook_worker_unavailable"),
    ):
        response = availability_harness_response(
            harness=harness,
            event_name="PreToolUse",
            reason_code=reason_code,
            reason="Native review unavailable.",
        )
        assert response["policy_action"] == "block"
        if harness == "codex":
            assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
        else:
            assert response["decision"] == "deny"


def test_unavailable_native_prompt_does_not_allow_supported_enforcing_hosts() -> None:
    for harness in ("claude-code", "codex"):
        response = availability_harness_response(
            harness=harness,
            event_name="UserPromptSubmit",
            reason_code="native_hook_event_unavailable",
            reason="Native review unavailable.",
        )
        assert response["policy_action"] == "block"
        assert response["decision"] == "block"
        assert response["reason_code"] == "native_prompt_unavailable"
    copilot = availability_harness_response(
        harness="copilot",
        event_name="UserPromptSubmit",
        reason_code="native_hook_event_unavailable",
        reason="Native review unavailable.",
    )
    assert copilot["behavior"] == "deny"
    watch = availability_harness_response(
        harness="claude-code",
        event_name="UserPromptSubmit",
        reason_code="native_hook_event_unavailable",
        reason="Native review unavailable.",
    )
    assert watch["policy_action"] == "block"


def test_availability_blocks_grok_prompt_and_tools_but_continues_passive_lifecycle(tmp_path: Path) -> None:
    prompt = availability_harness_response(
        harness="grok",
        event_name="UserPromptSubmit",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert prompt["decision"] == "block"
    session = availability_harness_response(
        harness="grok",
        event_name="SessionStart",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert session == {}
    aliased = availability_harness_response(
        harness="grok",
        event_name="session_start",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert aliased == {}
    subagent = availability_harness_response(
        harness="grok",
        event_name="subagent_start",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert subagent == {}
    submitted = availability_harness_response(
        harness="grok",
        event_name="UserPromptSubmitted",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert submitted["decision"] == "block"
    compact = availability_harness_response(
        harness="grok",
        event_name=" userpromptsubmit ",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert compact["decision"] == "block"
    grok_post = availability_harness_response(
        harness="grok",
        event_name="PostToolUse",
        reason_code="native_post_tool_unavailable",
        reason="native unavailable",
    )
    assert grok_post == {}
    withheld = availability_harness_response(
        harness="cursor",
        event_name="PostToolUse",
        reason_code="native_post_tool_unavailable",
        reason="native unavailable",
    )
    assert withheld["continue"] is True
    assert withheld["policy_action"] == "allow"
    assert withheld["reason_code"] == "native_post_tool_unavailable"
    curl = availability_harness_response(
        harness="grok",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        reason="native unavailable",
    )
    assert curl["decision"] == "deny"
    permission = availability_harness_response(
        harness="claude-code",
        event_name="PermissionRequest",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert permission["hookSpecificOutput"]["decision"]["behavior"] == "deny"
    permission_v2 = availability_harness_response(
        harness="claude-code",
        event_name="PermissionRequestV2",
        reason_code="native_hook_event_unavailable",
        reason="native unavailable",
    )
    assert permission_v2["hookSpecificOutput"]["decision"]["behavior"] == "deny"
    alias = availability_harness_response(
        harness="cursor",
        event_name="beforeShellExecution",
        reason_code="native_pre_tool_unavailable",
        reason="native unavailable",
    )
    assert alias["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_canonical_event_uses_only_the_resident_event_projection(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as availability

    calls = []

    def project(fields, *, guard_home, deadline):
        calls.append((fields, guard_home, deadline))
        return {"event_name": "PermissionRequest", "worker_event_name": "copilotPermissionRequest"}

    monkeypatch.setattr(availability, "_native_availability", project)
    payload = {"hook_event_name": "copilotPermissionRequest", "tool_input": {"body": "unrelated"}}
    assert canonical_hook_event_name(payload, guard_home=tmp_path, deadline=4.0) == "PermissionRequest"
    assert calls == [({"hook_event_name": "copilotPermissionRequest"}, tmp_path, 4.0)]


def test_complete_native_outage_preserves_wire_event_and_safe_fallback(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(policy, "_runtime_availability", lambda *_args, **_kwargs: None)
    assert canonical_hook_event_name({"hook_event_name": "PostToolUse"}) == "PostToolUse"
    assert canonical_hook_event_name({"hook_event_name": "post_toolcall"}) == "post_toolcall"


def test_prompt_alias_stays_blocked_when_rust_is_unavailable(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(policy, "_runtime_availability", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(policy, "_standalone_unavailable_response", lambda *_args, **_kwargs: None)
    event_name = canonical_hook_event_name({"hook_event_name": "prompt"})
    assert event_name == "UserPromptSubmit"
    response = availability_harness_response(
        harness="claude-code",
        event_name=event_name,
        reason_code="native_hook_event_unavailable",
        reason="Native review unavailable.",
    )
    assert response["decision"] == "block"


def test_offline_worker_delivery_is_independent_across_calls(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy

    monkeypatch.setattr(policy, "native_render_fail_closed_response", lambda *args, **kwargs: None)

    def offline(host, event="PostToolUse"):
        return availability_harness_response(
            harness=host, event_name=event, reason="Unavailable", reason_code="$reason", missing_worker=True
        )

    for host in ("pi", "omp", "pi-agent", "pi_coding_agent", " OH_MY_PI "):
        answer = offline(host)
        assert answer["reason_code"] == "$reason"
        mediation = answer["structured_content_mediation"]
        assert isinstance(mediation, dict) and mediation["action"] == "withhold"
        mediation.clear()
        assert offline(host)["structured_content_mediation"]
        assert "structured_content_mediation" not in offline(host, "PreToolUse")
    assert "structured_content_mediation" not in offline("codex")


def test_missing_worker_uses_complete_delivery_for_an_earlier_resident(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as policy
    from codex_plugin_scanner.guard import native_hook_render

    legacy = {"policy_action": "observe", "structured_outage": {}}
    monkeypatch.setattr(native_hook_render, "native_render_cli", lambda *_args, **_kwargs: ("document", legacy))
    delivery = {"policy_action": "observe", "structured_content_mediation": {"action": "withhold"}}

    def bundled(feature, request, *, deadline):
        assert feature == "native-hook-availability-delivery-v1"
        assert request["delivery"] and request["missing_worker"]
        assert deadline == 1.0
        return {"delivery": delivery}

    monkeypatch.setattr(policy, "_standalone_unavailable_response", bundled)
    assert (
        availability_harness_response(
            harness="pi-agent",
            event_name="PostToolUse",
            reason="Worker unavailable.",
            reason_code="native_hook_worker_unavailable",
            missing_worker=True,
            deadline=1.0,
        )
        == delivery
    )
    assert "structured_outage" in legacy


def test_missing_resident_uses_standalone_availability_response(monkeypatch) -> None:
    from codex_plugin_scanner.guard import native_hook_availability, native_hook_render
    from codex_plugin_scanner.guard.mdm import runtime_request

    # Leave 100 ms on the caller's budget, less than the standalone cap.
    monkeypatch.setattr(native_hook_availability, "monotonic", lambda: 0.9)
    monkeypatch.setattr(native_hook_render, "native_render_cli", lambda *_args, **_kwargs: None)

    def answer(feature, command, request, *, output_limit, deadline, bounded_input, allow_bundled_helper):
        assert feature == "native-hook-availability-delivery-v1"
        assert command == "hook-unavailable-event"
        assert request == {
            "harness": "pi-agent",
            "event_name": "PostToolUse",
            "reason": "Worker unavailable.",
            "reason_code": "native_hook_worker_unavailable",
            "prompt_reason": None,
            "missing_worker": True,
            "delivery": True,
        }
        assert output_limit == 64 * 1024
        assert deadline == 1.0
        assert bounded_input is True
        assert allow_bundled_helper is True
        return {
            "delivery": {"policy_action": "observe", "structured_content_mediation": {"action": "withhold"}},
        }

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert availability_harness_response(
        harness="pi-agent",
        event_name="PostToolUse",
        reason="Worker unavailable.",
        reason_code="native_hook_worker_unavailable",
        missing_worker=True,
        deadline=1.0,
    ) == {
        "policy_action": "observe",
        "structured_content_mediation": {"action": "withhold"},
    }

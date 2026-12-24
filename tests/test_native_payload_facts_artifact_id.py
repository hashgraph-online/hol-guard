from pathlib import Path
from types import SimpleNamespace

from tests import native_payload_facts_probe as native_payload_facts


def test_native_payload_facts_uses_resident_artifact_identity(monkeypatch, tmp_path: Path) -> None:
    seen: dict[str, object] = {}

    def resident_request(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict)
        seen.update(request)
        return {
            "schema": "guard-hook-payload-facts-result.v1",
            "result": {
                "request_id": request["request_id"],
                "event_name": "PreToolUse",
                "command_only": True,
                "command": "echo hi",
                "tool_name": "Bash",
                "launch_target": "echo hi",
                "artifact_id": "claude-code:native-pretool:Bash",
            },
        }

    monkeypatch.setattr(native_payload_facts, "_resident_request", resident_request)
    monkeypatch.setattr(native_payload_facts, "native_runtime_status", lambda **_: SimpleNamespace(identity=None))

    facts = native_payload_facts.native_hook_facts(
        {"event": "PreToolUse", "tool_name": "Bash"},
        tmp_path,
        harness="claude-code",
    )

    assert facts is not None
    assert facts.artifact_id == "claude-code:native-pretool:Bash"
    assert seen["payload"]["_guard_hook_harness"] == "claude-code"


def test_native_hook_facts_owner_keeps_command_and_read_identity(live_hook_root: Path) -> None:
    from codex_plugin_scanner.guard import native_payload_facts as shipped
    from codex_plugin_scanner.guard.native_context import ensure_resident_prerequisite
    from codex_plugin_scanner.guard.native_execution import _resident_request

    assert not hasattr(shipped, "NativePayloadFacts")
    assert not hasattr(shipped, "native_hook_facts")
    home = live_hook_root / "guard-home"
    assert ensure_resident_prerequisite(home)
    for tool, inputs, command, launch_target in (
        ("Bash", {"command": "echo hi"}, "echo hi", "echo hi"),
        ("Read", {"file_path": "/example/path"}, None, "/example/path"),
    ):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inputs}
        request_id = f"hook-facts-retirement-{tool}"
        request = {
            "schema": "guard-hook-payload-facts-request.v1",
            "request_id": request_id,
            "payload": shipped.native_hook_facts_payload(payload, harness="claude-code"),
        }
        expected = {
            "request_id": request_id,
            "event_name": "PreToolUse",
            "command_only": command is not None,
            "command": command,
            "tool_name": tool,
            "launch_target": launch_target,
            "artifact_id": f"claude-code:native-pretool:{tool}",
        }
        reply = _resident_request(
            operation="hook_payload_facts",
            request=request,
            guard_home=home,
            timeout_seconds=5.0,
            required_feature="hook-payload-facts-v1",
            response_schema="guard-hook-payload-facts-result.v1",
        )
        assert reply == {"schema": "guard-hook-payload-facts-result.v1", "result": expected}
        assert native_payload_facts.native_hook_facts(payload, home, harness="claude-code") == (
            native_payload_facts.NativePayloadFacts(
                "PreToolUse", command is not None, command, tool, launch_target, expected["artifact_id"]
            )
        )

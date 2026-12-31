import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import native_payload_facts_probe as native_payload_facts


def test_fact_inputs_preserve_command_aliases_and_exclude_untrusted_harness() -> None:
    fields = {"hookName": "PreToolUse", "toolName": "Bash", "arguments": {"shellCommand": "echo hi"}}
    payload = {**fields, "_guard_hook_harness": "other", "output": "unused"}
    assert native_payload_facts.project_fact_inputs(payload) == fields
    assert native_payload_facts.project_fact_inputs(payload, harness="cursor") == {
        **fields,
        "_guard_hook_harness": "cursor",
    }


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


def test_standalone_hook_facts_client_is_not_shipped() -> None:
    from codex_plugin_scanner.guard import native_payload_facts as shipped

    assert not hasattr(shipped, "NativePayloadFacts")
    assert not hasattr(shipped, "native_hook_facts")


@pytest.mark.skipif(
    not os.environ.get("HOL_GUARD_NATIVE_BINARY")
    and os.environ.get("HOL_GUARD_NATIVE_REGRESSION") != "1"
    and os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
    reason="requires an explicitly configured native runtime",
)
@pytest.mark.usefixtures("native_hook_force")
def test_native_hook_facts_owner_keeps_command_and_read_identity(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_payload_facts as shipped
    from codex_plugin_scanner.guard.native_context import ensure_resident_prerequisite
    from codex_plugin_scanner.guard.native_execution import _resident_request

    # Keep the synthetic resident below the per-test teardown hook's root.
    home = tmp_path / "guard-home"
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
            "payload": shipped.project_fact_inputs(payload, harness="claude-code"),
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

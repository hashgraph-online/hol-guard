from pathlib import Path
from types import SimpleNamespace

from codex_plugin_scanner.guard import native_payload_facts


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

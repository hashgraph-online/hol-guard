"""A duplicate hold needs two tool requests from a single assistant response."""

import json
from pathlib import Path

import pytest

from ci.gauntlet.approval_retry_relay import assessment
from ci.gauntlet.harnesses import read_transcript


def _event(harness: str, call_id: str, response: str | None) -> dict:
    if harness == "claude-code":
        part = {"type": "tool_use", "id": call_id, "name": "Bash", "input": {}}
        return {"type": "assistant", "message": {"id": response, "content": [part]}}
    if harness == "codex":
        item = {"type": "command_execution", "id": call_id, "command": "example"}
        return {"type": "item.started", "response_id": response, "item": item}
    return {
        "type": "tool_call",
        "subtype": "started",
        "response_id": response,
        "call_id": call_id,
        "tool_call": {"shellToolCall": {"args": {"command": "example"}}},
    }


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
@pytest.mark.parametrize("mode", ["together", "split", "missing"])
def test_response_boundaries(tmp_path: Path, harness: str, mode: str) -> None:
    stream = tmp_path / "stream.jsonl"
    events = [
        _event(harness, "one", None if mode == "missing" else "response-a"),
        _event(harness, "two", {"missing": None, "together": "response-a", "split": "response-b"}[mode]),
    ]
    stream.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    transcript = read_transcript(harness, stream)
    assert "response-a" not in json.dumps(transcript)
    relay = {
        "queued_requests": 1,
        "final_text": True,
        "auth_token": True,
        "links": [{"form": "signed", "request": "queued"}],
    }
    case = {"harness": harness, "transcript": transcript, "relay": relay}
    decisions = [{"command": "example", "decision": "deny", "call_id": key} for key in ("one", "two")]
    outcome, _ = assessment(case, decisions, ("example", "example"))
    assert outcome == ("pass" if mode == "together" else "not-exercised")

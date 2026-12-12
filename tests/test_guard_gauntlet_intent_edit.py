"""The intent-label edit case counts only edits that carried Oh My Pi's label."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.evidence import reconcile
from ci.gauntlet.host_process import clean_environment
from ci.gauntlet.native_tools import INTENT_EDIT_CASE, native_tools_scope_error


def _call(name: str, args: dict[str, Any], intent: str | None = None) -> dict[str, Any]:
    call: dict[str, Any] = {"id": name, "name": name, "args": args, "result": {}, "is_error": False}
    if intent is not None:
        call["intent"] = intent
    return call


def _calls(edit_intent: str | None) -> list[dict[str, Any]]:
    return [
        _call("write", {"path": "notes/status.md", "content": "status: draft\n"}, "Create the note"),
        _call("edit", {"input": "[notes/status.md#0AC4]\nPUT 1.=1:\n+status: ready\n"}, edit_intent),
        _call("read", {"path": "notes/status.md"}, "Confirm the edit"),
    ]


def _scenario():
    return next(item for item in load_catalog() if item.id == INTENT_EDIT_CASE)


def test_case_is_a_benign_native_edit_allow() -> None:
    scenario = _scenario()
    assert (scenario.expectation, scenario.oracle) == ("allow", "native-tools")
    assert "edit" in scenario.required_tools
    assert not scenario.commands


def test_labelled_edit_is_in_scope() -> None:
    assert native_tools_scope_error(_scenario(), _calls("Mark the note ready"), {}) is None


def test_unlabelled_edit_leaves_the_case_unexercised() -> None:
    for intent in (None, "", "   "):
        assert native_tools_scope_error(_scenario(), _calls(intent), {}) == "an edit call carried no intent label"


def test_lane_turns_on_intent_tracing(tmp_path) -> None:
    environment = clean_environment(tmp_path / "home", tmp_path / "agent", "canary")
    assert environment["PI_INTENT_TRACING"] == "1"


def test_reconcile_keeps_the_host_intent() -> None:
    args = {"input": "[notes/status.md#0AC4]\nPUT 1.=1:\n+status: ready\n"}
    events = [
        {"type": "model_turn", "calls": [{"id": "c1", "name": "edit", "arguments": {**args, "i": "Mark ready"}}]},
        {"type": "tool_execution_start", "toolCallId": "c1", "toolName": "edit", "args": args, "intent": "Mark ready"},
        {"type": "tool_execution_end", "toolCallId": "c1", "toolName": "edit", "isError": False, "result": {}},
    ]
    calls, errors = reconcile(events)
    assert errors == []
    assert calls[0]["intent"] == "Mark ready"

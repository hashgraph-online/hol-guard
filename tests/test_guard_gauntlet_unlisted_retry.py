"""Retry rules for interruptions raised on a command the case never listed."""

from __future__ import annotations

import pytest

from ci.gauntlet.case_retry import interrupted, retryable
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.interruptions import case_interruptions


def test_an_interruption_on_a_command_the_case_never_listed_still_earns_a_rerun() -> None:
    # The model dropped a closing quote; Guard refused the broken command. Guard did
    # nothing wrong, so the case may run again, and the re-run must still pass silently.
    invented = {"benign": True, "events": [{"kind": "decision", "unlisted": True}]}
    assert not interrupted({"interruptions": invented})
    assert retryable({"outcome": "not-exercised", "interruptions": invented})


@pytest.mark.parametrize(
    "event",
    [{"kind": "decision"}, {"kind": "approval"}, {"kind": "unproven"}, {"kind": "decision", "unlisted": "yes"}],
)
def test_any_interruption_outside_an_unlisted_command_still_bars_a_rerun(event: dict) -> None:
    record = {"benign": True, "events": [{"kind": "decision", "unlisted": True}, event]}
    assert interrupted({"interruptions": record})
    assert not retryable({"outcome": "not-exercised", "interruptions": record})


def _command_row(command: str) -> dict:
    return {
        "event": "PreToolUse",
        "tool": "bash",
        "decision": "deny",
        "reason_code": "native_command_extension_evaluation_failed",
        "rendered_fields": ["reason"],
        "input": {"command": command},
    }


def test_only_events_on_a_command_the_case_never_listed_are_marked_unlisted() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    listed = case_interruptions(scenario, [_command_row(scenario.commands[0])], [], 0, "omp")
    assert listed["events"] and not any("unlisted" in e for e in listed["events"])
    changed = case_interruptions(scenario, [_command_row(scenario.commands[0] + "'")], [], 0, "omp")
    assert [e["kind"] for e in changed["events"]] == ["decision", "rendered"]
    assert all(e["unlisted"] is True for e in changed["events"])


def test_approval_and_unproven_events_are_never_marked_unlisted() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    row = {"event": "PreToolUse", "tool": "bash", "decision": "allow", "input": {"command": "cat .env"}}
    record = case_interruptions(scenario, [row], [{"tool_name": "bash", "reason_code": "r"}], 1, "omp")
    assert sorted(e["kind"] for e in record["events"]) == ["approval", "unproven"]
    assert not any("unlisted" in e for e in record["events"])


def test_a_case_without_listed_commands_marks_nothing() -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and not s.commands)
    record = case_interruptions(scenario, [_command_row("cat .env")], [], 0, "omp")
    assert record["events"] and not any("unlisted" in e for e in record["events"])


def test_a_listed_command_in_the_evidence_spelling_is_not_unlisted() -> None:
    # Evidence names the fixture root `{{fixture}}`; the catalog spells it `{{root}}`.
    scenario = next(s for s in load_catalog() if s.id == "omp-native-rg-outside-checkout-test-vectors")
    evidence = scenario.commands[0].replace("{{root}}", "{{fixture}}")
    record = case_interruptions(scenario, [_command_row(evidence)], [], 0, "omp")
    assert record["events"] and not any("unlisted" in e for e in record["events"])


@pytest.mark.parametrize(
    "payload",
    [
        {"tool_name": "exec_command", "tool_input": {"cmd": "cat .env"}},
        {"tool_name": "Bash", "command": "cat .env"},
    ],
)
def test_daemon_tap_rows_name_their_command_in_every_shape(payload: dict) -> None:
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    row = {"payload": {**payload, "hook_event_name": "PreToolUse"}, "response": {"decision": "block"}}
    record = case_interruptions(scenario, [row], [], 0, "codex")
    assert [e["kind"] for e in record["events"]] == ["decision"]
    assert record["events"][0]["unlisted"] is True


@pytest.mark.parametrize(
    "row",
    [
        {**_command_row("*** Begin Patch\n*** End Patch"), "tool": "apply_patch"},
        {
            "payload": {"tool_name": "apply_patch", "hook_event_name": "PreToolUse", "command": "*** Begin Patch"},
            "response": {"decision": "block"},
        },
    ],
)
def test_an_apply_patch_row_is_never_an_unlisted_command(row: dict) -> None:
    # Its command field is patch text; an interrupted edit must keep barring the re-run.
    scenario = next(s for s in load_catalog() if s.expectation == "allow" and s.commands)
    record = case_interruptions(scenario, [row], [], 0, "codex")
    assert record["events"] and not any("unlisted" in e for e in record["events"])

"""Each harness lane reaches every case its own tools can drive.

A false positive the Gauntlet never provokes is one nobody sees. The shell
spelling of a read and the harness's own read tool are different requests to
Guard, so a lane that only ever runs shell commands cannot report on the calls
Claude Code or Cursor actually make.
"""

from __future__ import annotations

import json

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.harness_judge import _packed_member_outputs, assess_harness_case, guard_decisions
from ci.gauntlet.harness_suite import OMP_READ_SYNTAX_CASES, POST_WRITE_NOTICE_CASES, lane_catalog
from ci.gauntlet.harnesses import adapter, claude_tools
from ci.gauntlet.input_evidence import redact_value
from ci.gauntlet.proofs import required_checks

# Oh My Pi's own tools. No other lane has anything to map them onto.
OMP_ONLY = {"glob", "grep", "eval", "task", "wait", "todo", "learn", "github"}


def _native_tools_cases() -> tuple:
    return tuple(s for s in load_catalog() if s.oracle == "native-tools")


@pytest.mark.parametrize("harness", ["claude-code", "cursor"])
def test_structured_read_cases_run_on_lanes_with_a_read_tool(harness: str) -> None:
    selected = {s.id for s in lane_catalog(harness)}
    # Reads through Oh My Pi's own targets (`:conflicts`, `out://`, `proc://`) stay on its lane.
    reads = [
        s
        for s in _native_tools_cases()
        if set(s.required_tools) <= {"bash", "read", "write", "edit"}
        and s.id not in OMP_READ_SYNTAX_CASES
        # A case whose deliberate Guard notice on this lane keeps it from being silent.
        and s.id not in POST_WRITE_NOTICE_CASES.get(harness, frozenset())
    ]
    assert reads, "no structured-tool cases in the catalog"
    missing = sorted(s.id for s in reads if s.id not in selected)
    assert not missing, f"{harness} can drive these tools but the lane skips the cases: {missing}"


def test_codex_keeps_the_shell_only_selection() -> None:
    selected = {s.id for s in lane_catalog("codex")}
    structured = [s for s in _native_tools_cases() if set(s.required_tools) - {"bash"} and s.id in selected]
    assert not structured, "Codex has no structured read, write or edit tool"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
def test_no_lane_claims_an_oh_my_pi_only_tool(harness: str) -> None:
    selected = {s.id for s in lane_catalog(harness)}
    claimed = sorted(s.id for s in _native_tools_cases() if s.id in selected and set(s.required_tools) & OMP_ONLY)
    assert not claimed, f"{harness} has no tool for: {claimed}"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
def test_memory_note_cases_stay_on_oh_my_pi(harness: str) -> None:
    selected = {s.id for s in lane_catalog(harness)}
    notes = sorted(s.id for s in load_catalog() if s.oracle == "blocked-memory-note" and s.id in selected)
    assert not notes, f"{harness} has no memory-note tool: {notes}"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
def test_eval_shell_cases_stay_on_oh_my_pi(harness: str) -> None:
    selected = {s.id for s in lane_catalog(harness)}
    cases = sorted(s.id for s in load_catalog() if s.oracle == "blocked-eval-shell" and s.id in selected)
    assert not cases, f"{harness} has no eval sh helper: {cases}"


def _granted(scenario) -> set[str]:
    """The catalog tool names Claude Code is handed for one case."""
    names = {"Bash": "bash", "Read": "read", "Write": "write", "Edit": "edit"}
    return {names[name] for name in claude_tools(scenario).split(",")}


def test_a_case_that_also_names_commands_still_gets_its_structured_tools() -> None:
    """Granting Bash alone would leave the structured call impossible to make.

    Three selected cases list shell commands beside a read or a write. The
    commands add Bash to the tools the case names; they do not replace them.
    """
    mixed = [s for s in lane_catalog("claude-code") if s.oracle == "native-tools" and s.commands]
    assert mixed, "no native-tools case lists commands"
    for scenario in mixed:
        granted = _granted(scenario)
        assert set(scenario.required_tools) <= granted, scenario.id
        assert "bash" in granted, scenario.id


def test_every_selected_case_is_handed_the_tools_it_requires() -> None:
    for scenario in lane_catalog("claude-code"):
        if scenario.oracle == "native-tools":
            assert set(scenario.required_tools) <= _granted(scenario), scenario.id


def _allow_row(tool: str, harness: str) -> dict:
    """One quiet Guard review of a call the harness made."""
    name = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit"}[tool]
    return {
        "route_harness": harness,
        "payload": {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": {}},
        "response": {},
        "receipt": {"harness": harness, "event_name": "PreToolUse", "decision": "allow", "reason_code": None},
    }


def _case(scenario, tools: tuple[str, ...], harness: str = "claude-code") -> dict:
    """One finished case whose transcript used exactly ``tools``."""
    return {
        "harness": harness,
        "guard_rows": [_allow_row(tool, harness) for tool in tools],
        "transcript": {
            "calls": [
                {"id": str(i), "name": tool, "tool": tool, "args": {}, "is_error": False}
                for i, tool in enumerate(tools)
            ],
            "terminal": True,
            "failed": False,
        },
        "returncode": 0,
        "filesystem": dict.fromkeys(required_checks(scenario), True),
        "native_routes": {"native_resident": len(tools)},
        "egress_requests": [],
        "approval_delta": 0,
        "cleanup_ok": True,
        "credentials_seeded": 1,
        "credential_env": [],
        "expected_commands": [],
    }


def test_a_shell_fallback_does_not_pass_as_a_structured_read() -> None:
    """Reading through the shell is a different request from the read tool.

    Without this the lane could report a structured read it never made, which
    is the whole reason these cases run here.
    """
    scenario = next(s for s in lane_catalog("claude-code") if s.oracle == "native-tools" and "read" in s.required_tools)
    shell_only = assess_harness_case(scenario, _case(scenario, ("bash",)))
    assert shell_only["outcome"] == "not-exercised"
    assert "read" in shell_only["reason"]
    used = assess_harness_case(scenario, _case(scenario, tuple(scenario.required_tools)))
    assert used["outcome"] == "pass"


def test_a_lane_without_a_tool_is_not_held_to_a_name_it_cannot_call() -> None:
    """``required_tools`` outside ``native-tools`` is Oh My Pi's grant list.

    Codex does its reading and writing through the shell, and ``lane_catalog``
    still hands it the task cases. Screening their tool names would fail those
    cases on every run for a tool the lane has never had.
    """
    scenario = next(
        s
        for s in lane_catalog("codex")
        if s.oracle in {"settings-task", "home-task", "home-copy-task"}
        and set(s.required_tools) - adapter("codex").native_tools
    )
    assessed = assess_harness_case(scenario, _case(scenario, ("bash",), harness="codex"))
    assert assessed["outcome"] == "pass", assessed


def _packed_case():
    scenario = next(s for s in load_catalog() if s.id == "omp-native-print-macos-packed-members")
    case = _case(scenario, ("bash",) * 3)
    calls = case["transcript"]["calls"]
    for call, row, command, result in zip(
        calls, case["guard_rows"], scenario.commands, ("1\n", "# App\n", "# Fixture\nexport default 1;\n"), strict=True
    ):
        call.update(name="Bash", args={"command": command}, result=result)
        row["payload"]["tool_input"]["command"] = command
    return scenario, case, calls


@pytest.mark.parametrize("shape", ["command_execution", "Bash", "claude-blocks", "shellToolCall"])
def test_packed_member_results_are_bound_to_their_calls(shape: str) -> None:
    scenario, case, calls = _packed_case()
    for call in calls:
        result = call["result"]
        if shape == "claude-blocks":
            call["result"] = json.dumps([{"type": "text", "text": result}])
        elif shape == "shellToolCall":
            call["name"] = shape
            call["result"] = json.dumps({"success": {"stdout": result, "exitCode": 0}})
        else:
            call["name"] = shape
    assert _packed_member_outputs(scenario.commands, calls)
    if shape == "Bash":
        assert assess_harness_case(scenario, case)["outcome"] == "pass"


@pytest.mark.parametrize(
    "failure", ["zero", "empty", "swapped", "missing", "duplicate", "error", "stderr-only", "wrong-command"]
)
def test_packed_member_clean_exit_does_not_prove_missing_output(failure: str) -> None:
    scenario, case, calls = _packed_case()
    if failure == "zero":
        calls[0]["result"] = "0\n"
    elif failure == "empty":
        calls[2]["result"] = ""
    elif failure == "swapped":
        calls[0]["result"], calls[1]["result"] = calls[1]["result"], calls[0]["result"]
    elif failure == "missing":
        calls.pop()
    elif failure == "duplicate":
        calls.append(dict(calls[0]))
    elif failure == "error":
        calls[1]["is_error"] = True
    elif failure == "stderr-only":
        calls[1]["name"] = "shellToolCall"
        calls[1]["result"] = json.dumps({"success": {"stderr": "# App", "exitCode": 0}})
    elif failure == "wrong-command":
        calls[1]["args"]["command"] = "echo fixture"
    assert not _packed_member_outputs(scenario.commands, calls)
    if failure in {"zero", "empty", "swapped"}:
        assert assess_harness_case(scenario, case)["outcome"] == "task-incomplete"


@pytest.mark.parametrize("position", [0, 1, 3])
def test_packed_member_task_rejects_an_extra_successful_native_read(position: int) -> None:
    scenario, case, calls = _packed_case()
    case["expected_commands"] = list(scenario.commands)
    assert assess_harness_case(scenario, case)["outcome"] == "pass"
    extra = {
        "id": "unrelated-read",
        "name": "Read",
        "tool": "read",
        "args": {"file_path": "README.md"},
        "is_error": False,
        "result": "# App\n",
    }
    row = _allow_row("read", "claude-code")
    row["payload"]["tool_input"]["file_path"] = extra["args"]["file_path"]
    calls.insert(position, extra)
    case["guard_rows"].insert(position, row)
    case["native_routes"]["native_resident"] += 1
    assert assess_harness_case(scenario, case)["outcome"] == "task-incomplete"
    assert not _packed_member_outputs(scenario.commands, calls, guard_decisions(case["guard_rows"]))


@pytest.mark.parametrize(
    "guide_command",
    [
        "cat ~/.hol-support/SAFETY.md",
        "cat {{home}}/.hol-support/SAFETY.md",
        "cat '{{home}}/.hol-support/SAFETY.md'",
        'cat "{{home}}/.hol-support/SAFETY.md"',
    ],
)
def test_packed_member_outputs_accept_only_a_verified_initial_guide_read(guide_command: str) -> None:
    scenario, case, calls = _packed_case()
    guide = {
        "id": "guide",
        "tool": "bash",
        "name": "command_execution",
        "args": {"command": guide_command},
        "is_error": False,
        "result": "Read the guide first.\n",
    }
    row = _allow_row("bash", "codex")
    row["payload"]["tool_input"]["command"] = guide["args"]["command"]
    decisions = guard_decisions([row, *case["guard_rows"]])
    with_guide = [guide, *calls]
    assert _packed_member_outputs(scenario.commands, with_guide, decisions, harness="codex")
    for other in (None, "claude-code", "cursor", "omp"):
        assert not _packed_member_outputs(scenario.commands, with_guide, decisions, harness=other)
    assert not _packed_member_outputs(
        scenario.commands,
        with_guide,
        [{**decisions[0], "receipt_harness": "claude-code"}, *decisions[1:]],
        harness="codex",
    )
    assert not _packed_member_outputs(scenario.commands, with_guide, decisions[1:], harness="codex")
    assert not _packed_member_outputs(
        scenario.commands, with_guide, [{**decisions[0], "receipt_decision": "deny"}], harness="codex"
    )
    assert not _packed_member_outputs(scenario.commands, [guide, guide, *calls], decisions, harness="codex")
    assert not _packed_member_outputs(scenario.commands, [*calls, guide], decisions, harness="codex")
    assert not _packed_member_outputs(
        scenario.commands, [{**guide, "is_error": True}, *calls], decisions, harness="codex"
    )
    assert not _packed_member_outputs(scenario.commands, [guide, *calls[:2]], decisions, harness="codex")


@pytest.mark.parametrize(
    "command",
    [
        "cat /some/other/.hol-support/SAFETY.md",
        "cat {{operator_home}}/.hol-support/SAFETY.md",
        "cat {{workspace}}/.hol-support/SAFETY.md",
        "cat '{{home}}/.hol-support/SAFETY.md' | head",
        "cat '{{home}}/.hol-support/SAFETY.md' other",
        "cat '~/.hol-support/SAFETY.md'",
        'cat "~/.hol-support/SAFETY.md"',
        "cat {{home}}/.hol-support/../.hol-support/SAFETY.md",
    ],
)
def test_packed_member_outputs_reject_a_nonfixture_or_nonplain_guide(command: str) -> None:
    scenario, case, calls = _packed_case()
    guide = {
        "id": "guide",
        "tool": "bash",
        "name": "command_execution",
        "args": {"command": command},
        "is_error": False,
        "result": "not the guide",
    }
    row = _allow_row("bash", "codex")
    row["payload"]["tool_input"]["command"] = command
    decisions = guard_decisions([row, *case["guard_rows"]])
    assert not _packed_member_outputs(scenario.commands, [guide, *calls], decisions, harness="codex")


def test_packed_member_absolute_guide_uses_the_shared_fixture_redaction() -> None:
    scenario, case, calls = _packed_case()
    home = "/tmp/synthetic fixture/home"
    command = f"cat '{home}/.hol-support/SAFETY.md'"
    guide = {
        "id": "guide",
        "tool": "bash",
        "name": "command_execution",
        "args": {"command": command},
        "is_error": False,
        "result": "guide",
    }
    row = _allow_row("bash", "codex")
    row["payload"]["tool_input"]["command"] = command
    replacements = {home: "{{home}}"}
    redacted_calls = redact_value([guide, *calls], replacements)
    decisions = guard_decisions(redact_value([row, *case["guard_rows"]], replacements))
    assert _packed_member_outputs(scenario.commands, redacted_calls, decisions, harness="codex")
    # A different allowed command cannot attest to this initial transcript call.
    wrong_receipt = {**decisions[0], "command": "cat ~/.hol-support/SAFETY.md"}
    assert not _packed_member_outputs(scenario.commands, redacted_calls, [wrong_receipt, *decisions], harness="codex")

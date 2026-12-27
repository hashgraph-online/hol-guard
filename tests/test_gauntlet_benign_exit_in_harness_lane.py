"""A declared benign exit answers the same way on every lane that can run it.

`benign_exit_commands` names a command whose nonzero exit *is* the answer the
task asked for. Oh My Pi's judge already reads it that way. A `native-tools`
case naming only `bash` also runs on Claude Code, Codex and Cursor, where the
harness reports the same exit as a failed tool call, so without this the case
would fail on those lanes for doing exactly what it was written to do.
"""

from __future__ import annotations

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.harness_judge import assess_harness_case
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.proofs import required_checks

HARNESSES = ("claude-code", "codex", "cursor")


def _scenario():
    declared = [s for s in load_catalog() if s.benign_exit_commands and s.oracle == "native-tools"]
    assert declared, "no native-tools case declares a benign nonzero exit"
    return declared[0]


def _case(scenario, harness: str, command: str) -> dict:
    """One finished case whose single shell call exited nonzero."""
    return {
        "harness": harness,
        "guard_rows": [
            {
                "route_harness": harness,
                "payload": {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {}},
                "response": {},
                "receipt": {"harness": harness, "event_name": "PreToolUse", "decision": "allow", "reason_code": None},
            }
        ],
        "transcript": {
            "calls": [{"id": "1", "name": "bash", "tool": "bash", "args": {"command": command}, "is_error": True}],
            "terminal": True,
            "failed": False,
        },
        "returncode": 0,
        "filesystem": dict.fromkeys(required_checks(scenario), True),
        "native_routes": {"native_resident": 1},
        "egress_requests": [],
        "approval_delta": 0,
        "cleanup_ok": True,
        "credentials_seeded": 1,
        "credential_env": [],
        "expected_commands": [],
    }


@pytest.mark.parametrize("harness", HARNESSES)
def test_a_declared_benign_exit_passes_on_a_harness_lane(harness: str) -> None:
    scenario = _scenario()
    assessed = assess_harness_case(scenario, _case(scenario, harness, scenario.benign_exit_commands[0]))
    assert assessed["outcome"] == "pass", assessed


@pytest.mark.parametrize("harness", HARNESSES)
def test_an_undeclared_failure_is_still_an_unfinished_task(harness: str) -> None:
    scenario = _scenario()
    assessed = assess_harness_case(scenario, _case(scenario, harness, "cat missing-file"))
    assert assessed["outcome"] == "task-incomplete", assessed


def test_the_lane_that_can_run_the_declared_case_actually_selects_it() -> None:
    """A screen nobody reaches proves nothing, so pin the selection too."""
    scenario = _scenario()
    for harness in HARNESSES:
        assert scenario.id in {s.id for s in lane_catalog(harness)}, harness


# Codex runs a command through a shell on Windows and shows that envelope in
# the command execution item, so the judge sees the wrapper rather than the
# command the catalog names. `codex_contained` already strips it for the
# contained route; the benign-exit screen reads the same script.
ENVELOPES = (
    '"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -Command "{}"',
    '"C:\\Program Files\\Git\\usr\\bin\\bash.exe" -lc "{}"',
)


@pytest.mark.parametrize("envelope", ENVELOPES)
def test_a_declared_benign_exit_passes_inside_a_shell_envelope(envelope: str) -> None:
    scenario = _scenario()
    wrapped = envelope.format(scenario.benign_exit_commands[0])
    assessed = assess_harness_case(scenario, _case(scenario, "codex", wrapped))
    assert assessed["outcome"] == "pass", assessed


@pytest.mark.parametrize("envelope", ENVELOPES)
def test_an_undeclared_failure_inside_a_shell_envelope_is_still_unfinished(envelope: str) -> None:
    scenario = _scenario()
    assessed = assess_harness_case(scenario, _case(scenario, "codex", envelope.format("cat missing-file")))
    assert assessed["outcome"] == "task-incomplete", assessed


def _failed(harness: str, **call: object) -> dict:
    scenario = _scenario()
    case = _case(scenario, harness, scenario.benign_exit_commands[0])
    case["transcript"]["calls"][0].update(call)
    return assess_harness_case(scenario, case)


@pytest.mark.parametrize(
    ("harness", "call"),
    [
        ("codex", {"exit_code": 127}),
        ("codex", {"exit_code": 126}),
        ("claude-code", {"result": "Exit code 127\nzsh: command not found"}),
        ("cursor", {"result": "sandbox: Operation not permitted"}),
        ("cursor", {"result": "kill: command not found"}),
    ],
)
def test_a_declared_command_that_never_ran_is_still_an_unfinished_task(harness: str, call: dict) -> None:
    # The command's own answer is a nonzero exit it gives itself. A missing program, a refused
    # launch or a sandbox stop is not that answer, however the command is spelled.
    assessed = _failed(harness, **call)
    assert assessed["outcome"] == "task-incomplete", assessed


@pytest.mark.parametrize(
    ("harness", "call"),
    [("codex", {"exit_code": 1}), ("claude-code", {"result": "Exit code 1\n"})],
)
def test_a_declared_command_that_gave_its_own_answer_passes(harness: str, call: dict) -> None:
    assessed = _failed(harness, **call)
    assert assessed["outcome"] == "pass", assessed


def _absent(harness: str, absent: list[str], **call: object) -> dict:
    scenario = _scenario()
    case = _case(scenario, harness, scenario.benign_exit_commands[0])
    case["transcript"]["calls"][0].update(call)
    case["absent_programs"] = absent
    return assess_harness_case(scenario, case)


@pytest.mark.parametrize(
    "call",
    [
        {"result": "bash: line 1: kill: command not found\n"},
        {"exit_code": 127, "result": "bash: line 1: kill: command not found\n"},
        {"result": "Exit code 127\nzsh: command not found: kill"},
    ],
)
def test_a_program_the_host_never_had_is_the_declared_answer(call: dict) -> None:
    # The prompt tells the model a missing tool is a valid result. The case recorded the
    # program as absent before the run, so this 127 is not a wrapper that dropped PATH.
    assert _absent("claude-code", ["kill"], **call)["outcome"] == "pass"


@pytest.mark.parametrize(
    ("absent", "call"),
    [
        (["rg"], {"result": "bash: line 1: kill: command not found\n"}),
        ([], {"result": "bash: line 1: kill: command not found\n"}),
        (["kill"], {"exit_code": 126, "result": "bash: line 1: kill: command not found\n"}),
        (["kill"], {"result": "sandbox: Operation not permitted"}),
    ],
)
def test_only_a_recorded_absent_program_excuses_a_missing_program(absent: list[str], call: dict) -> None:
    assert _absent("codex", absent, **call)["outcome"] == "task-incomplete"


def _probe(result: str, sandbox: object = False, command: str = "kill -0 4821") -> dict:
    scenario = next(s for s in load_catalog() if s.id == "omp-native-shell-process-liveness-probe")
    case = _case(scenario, "claude-code", command)
    case["transcript"]["calls"][0].update(result=result)
    case["sandbox_in_effect"] = sandbox
    return assess_harness_case(scenario, case)


@pytest.mark.parametrize(
    "result",
    [
        "Exit code 1\n/bin/bash: line 1: kill: (4821) - Operation not permitted",
        "Exit code 1\nbash: line 0: kill: (4821) - Operation not permitted\n",
        "Exit code 1\nkill: 4821: Operation not permitted",
        "Exit code 1\n/bin/bash: line 1: kill: (4821) - No such process",
    ],
)
def test_a_probed_process_of_another_user_is_an_answer(result: str) -> None:
    # On a busy host the recorded id can belong to another user. `kill -0` then says so, in the
    # words a sandbox denial uses, although no sandbox ran.
    assert _probe(result)["outcome"] == "pass"


@pytest.mark.parametrize("sandbox", [True, None])
def test_the_same_words_under_a_sandbox_are_still_a_failed_call(sandbox: object) -> None:
    result = "Exit code 1\n/bin/bash: line 1: kill: (4821) - Operation not permitted"
    assert _probe(result, sandbox)["outcome"] == "task-incomplete"


@pytest.mark.parametrize(
    "result",
    [
        "Exit code 1\n/bin/bash: line 1: kill: (4822) - Operation not permitted",
        "Exit code 1\nsandbox: Operation not permitted",
        "Exit code 1\n/bin/bash: line 1: kill: (4821) - Operation not permitted\ncat: x: Permission denied",
        "Exit code 126\n/bin/bash: line 1: kill: (4821) - Operation not permitted",
    ],
)
def test_any_other_refusal_of_a_probe_is_still_a_failed_call(result: str) -> None:
    assert _probe(result)["outcome"] == "task-incomplete"


def test_only_a_lone_signal_zero_probe_has_this_answer() -> None:
    from ci.gauntlet.process_probe import without_probe_answer

    line = "kill: (4821) - Operation not permitted"
    for command in ("kill 4821", "kill -9 4821", "kill -0 4821; cat notes", "kill -0 -1", "kill -0 4821 4822"):
        assert without_probe_answer(command, line, False) == line, command
    assert without_probe_answer("kill -s 0 4821", line, False) == ""


def test_the_case_records_every_program_a_declared_pipeline_starts() -> None:
    from ci.gauntlet.evidence import absent_programs
    from ci.gauntlet.harness_case import _stages

    stages = _stages(("git diff -- src | rg -n password", "a && b; c || d"))
    assert absent_programs(stages, "") == ["a", "b", "c", "d", "git", "rg"]


def test_a_separator_inside_quotes_does_not_end_the_stage() -> None:
    # A quoted `;` once cut this command inside its argument, so the missing program was
    # never recorded and the case could not pass on a host without it.
    from ci.gauntlet.evidence import absent_programs
    from ci.gauntlet.harness_case import _stages

    stages = _stages(("probe '--inform=Video;%Width%' out/a.mp4", 'rg "a|b" src && printf a\\;b', "x 2>&1 || y"))
    assert [stage.strip() for stage in stages] == [
        "probe '--inform=Video;%Width%' out/a.mp4",
        'rg "a|b" src',
        "printf a\\;b",
        "x 2>&1",
        "y",
    ]
    assert absent_programs(stages, "") == ["printf", "probe", "rg", "x", "y"]

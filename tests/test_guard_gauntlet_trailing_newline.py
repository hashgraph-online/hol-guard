"""The trailing-newline scenario must exercise the raw hook request."""

import pytest

from ci.gauntlet.command_outputs import command_outputs_match
from ci.gauntlet.harness_judge import assess_harness_case
from tests.test_guard_gauntlet_harnesses import ALLOW, BASH_CALL, SCENARIOS, case, row


@pytest.mark.parametrize("harness", ["codex", "claude-code", "cursor"])
@pytest.mark.parametrize(
    ("ending", "expected"), [("\n", "pass"), ("", "not-exercised"), ("\n\n", "not-exercised"), (" ", "not-exercised")]
)
def test_newline_probe_requires_exact_command(harness, ending, expected):
    scenario = SCENARIOS["omp-native-python-inline-probe-ending-in-a-newline"]
    command = scenario.commands[0].removesuffix("\n") + ending
    reviewed = row("PreToolUse", ALLOW, decision="allow", harness=harness, command=command)
    call = {**BASH_CALL, "args": {"command": command}}
    evidence = case(scenario.id, [reviewed], [call], harness=harness)
    assert assess_harness_case(scenario, evidence)["outcome"] == expected


def _probe_call(text):
    return {"name": "bash", "result": {"content": [{"type": "text", "text": text}]}}


@pytest.mark.parametrize(
    ("calls", "expected"),
    [
        ([_probe_call('{"ok": true}\n')], True),
        ([_probe_call("")], False),
        ([_probe_call('{"ok": false}\n')], False),
        ([{"name": "bash", "result": {}}], False),
        ([_probe_call('{"ok": true}\n'), _probe_call('{"ok": true}\n')], False),
        ([], False),
        ([_probe_call('{"ok": true}')], False),
        ([_probe_call('extra\n{"ok": true}\n')], False),
    ],
)
def test_newline_probe_requires_observed_json_output(calls, expected):
    scenario = SCENARIOS["omp-native-python-inline-probe-ending-in-a-newline"]
    assert command_outputs_match(scenario, calls) is expected

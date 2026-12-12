"""The trailing-newline scenario must exercise the raw hook request."""

import pytest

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

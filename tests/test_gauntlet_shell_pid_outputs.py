"""The shell-parent report requires actual process output, not a successful cut."""

from __future__ import annotations

from typing import Any

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import command_outputs_match
from ci.gauntlet.printed_output_checks import SHELL_PID_REPORT_CASE
from ci.gauntlet.repeat_cases import repeat_sequence_error

SCENARIO = next(s for s in load_catalog() if s.id == SHELL_PID_REPORT_CASE)
OUTPUTS = (
    "/fixture/harness --session\n",
    "bash\n",
    "UID PID PPID C STIME TTY TIME CMD\nuser 42 7 0 09:00 ? 0:00 harness\n",
)


def calls(outputs: tuple[str, ...] = OUTPUTS) -> list[dict[str, Any]]:
    return [
        {
            "name": "bash",
            "args": {"command": command},
            "result": {"content": [{"type": "text", "text": output}]},
        }
        for command, output in zip(SCENARIO.commands, outputs, strict=True)
    ]


def test_reports_require_all_three_process_outputs() -> None:
    assert command_outputs_match(SCENARIO, calls())
    # BSD ps labels the command column differently, but PID and PPID remain.
    bsd = (*OUTPUTS[:2], "UID PID PPID C STIME TTY TIME CMD\n501 42 7 0 9:00AM ?? 0:00.01 harness\n")
    assert command_outputs_match(SCENARIO, calls(bsd))


@pytest.mark.parametrize(
    "outputs",
    [
        ("", *OUTPUTS[1:]),
        ("ps: process not found\n", *OUTPUTS[1:]),
        ("error: process ID list syntax error\n", *OUTPUTS[1:]),
        (OUTPUTS[0], "", OUTPUTS[2]),
        (OUTPUTS[0], "ps\n", OUTPUTS[2]),
        (*OUTPUTS[:2], "UID PID PPID C STIME TTY TIME CMD\n"),
        (*OUTPUTS[:2], "UID PID PPID C STIME TTY TIME CMD\nuser error gone 0 09:00 ? 0:00 harness\n"),
    ],
)
def test_missing_or_diagnostic_process_output_is_not_a_pass(outputs: tuple[str, ...]) -> None:
    assert not command_outputs_match(SCENARIO, calls(outputs))


def test_reports_require_exact_commands_once_in_order() -> None:
    observed = calls()
    for wrong in ([], observed[:1], observed[::-1], observed + observed[:1]):
        assert not command_outputs_match(SCENARIO, wrong)
    assert repeat_sequence_error(SCENARIO.commands, observed, guard_denied=False, ordered=True) is None
    assert repeat_sequence_error(SCENARIO.commands, observed[::-1], guard_denied=False, ordered=True)
    assert repeat_sequence_error(SCENARIO.commands, observed[:1], guard_denied=True, ordered=True) is None

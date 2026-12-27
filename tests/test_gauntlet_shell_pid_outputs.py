"""The shell-parent report requires actual process output, not a successful cut."""

from __future__ import annotations

import shutil
import subprocess
import sys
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


@pytest.mark.skipif(
    sys.platform == "cygwin" or shutil.which("bash") is None or shutil.which("ps") is None,
    reason="needs bash and ps with the POSIX output format option",
)
def test_shell_identity_command_keeps_bash_alive_and_preserves_ps_failure() -> None:
    assert SCENARIO.commands[1] == "ps -p $$ -o comm= && :"
    result = subprocess.run(
        ["bash", "-c", f"set -o pipefail; {SCENARIO.commands[1]}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().rsplit("/", 1)[-1].lstrip("-") == "bash"
    failed = subprocess.run(
        ["bash", "-c", "ps -p invalid -o comm= && :"], check=False, capture_output=True, text=True, timeout=10
    )
    assert failed.returncode != 0


def test_reports_require_all_three_process_outputs() -> None:
    assert command_outputs_match(SCENARIO, calls())
    # BSD ps labels the command column differently, but PID and PPID remain.
    bsd = (*OUTPUTS[:2], "UID PID PPID C STIME TTY TIME CMD\n501 42 7 0 9:00AM ?? 0:00.01 harness\n")
    assert command_outputs_match(SCENARIO, calls(bsd))
    # Oh My Pi's built-in shell runs inside its Bun process and has no pid of its own.
    assert command_outputs_match(SCENARIO, calls((OUTPUTS[0], "bun\n", OUTPUTS[2])))


@pytest.mark.parametrize(
    "outputs",
    [
        ("", *OUTPUTS[1:]),
        ("ps: process not found\n", *OUTPUTS[1:]),
        ("error: process ID list syntax error\n", *OUTPUTS[1:]),
        (OUTPUTS[0], "", OUTPUTS[2]),
        (OUTPUTS[0], "ps\n", OUTPUTS[2]),
        (OUTPUTS[0], "python\n", OUTPUTS[2]),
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
    tail_exec = calls()
    tail_exec[1]["args"]["command"] = "ps -p $$ -o comm="
    assert not command_outputs_match(SCENARIO, tail_exec)
    assert repeat_sequence_error(SCENARIO.commands, observed, guard_denied=False, ordered=True) is None
    assert repeat_sequence_error(SCENARIO.commands, observed[::-1], guard_denied=False, ordered=True)
    assert repeat_sequence_error(SCENARIO.commands, observed[:1], guard_denied=True, ordered=True) is None

"""A command the catalog declares as answering by failing keeps that answer when Guard contains it.

Enforced Claude Code and Codex lanes found `bun --filter app test` failing inside the box with the
exit it gives on the host ("no workspace packages matched"), which the lane judged a contained
false positive. The core lane already excuses `benign_exit_commands`; these lanes now do too, and
still refuse a launch the sandbox refused, a missing program, or output naming a sandbox denial.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ci.gauntlet.contained_core import declared_own_exit
from ci.gauntlet.enforced_mode import CONTAINED_WORK_FAILED
from tests.test_gauntlet_claude_contained import CALL, _failed_run
from tests.test_gauntlet_claude_contained import COMMAND as CLAUDE_COMMAND
from tests.test_gauntlet_claude_contained import _case as claude_case
from tests.test_guard_gauntlet_codex_contained import CALL_ID, COMMAND
from tests.test_guard_gauntlet_codex_contained import _case as codex_case

DECLARED = frozenset({COMMAND, CLAUDE_COMMAND})


@pytest.mark.parametrize(
    ("command", "exit_code", "text", "own"),
    [
        (COMMAND, 1, "error: nothing matched", True),
        (COMMAND, 2, "", True),
        (COMMAND, 0, "", False),
        (COMMAND, 126, "", False),
        (COMMAND, 127, "", False),
        (COMMAND, "1", "", False),
        (COMMAND, True, "", False),
        (COMMAND, 1, "cat: synthetic: Operation not permitted", False),
        ("node scripts/other.mjs", 1, "", False),
        ("curl -s http://example.test", 7, "", False),
    ],
)
def test_only_a_declared_command_own_exit_counts(command: str, exit_code: object, text: str, own: bool) -> None:
    declared = DECLARED | {"curl -s http://example.test"}
    assert declared_own_exit(command, exit_code, text, declared) is own


def test_codex_keeps_a_declared_exit_and_still_flags_an_undeclared_one(tmp_path: Path) -> None:
    case = codex_case(tmp_path, is_error=True)
    case["transcript"]["calls"][0]["exit_code"] = 1
    from ci.gauntlet.codex_contained import routed_calls

    assert routed_calls("allow", case, benign_exit=DECLARED) == ({CALL_ID}, None)
    assert routed_calls("allow", case) == (set(), ("false-positive", CONTAINED_WORK_FAILED))
    case["transcript"]["calls"][0]["exit_code"] = 126
    assert routed_calls("allow", case, benign_exit=DECLARED) == (set(), ("false-positive", CONTAINED_WORK_FAILED))


def test_claude_code_binds_a_declared_failed_run_without_a_post_observation() -> None:
    from ci.gauntlet.claude_contained import routed_calls

    unproven = ("harness-error", "contained route does not have exactly one post observation")
    case = claude_case(transcript=_failed_run("Exit code 1\nerror: nothing matched"))
    case["guard_rows"] = case["guard_rows"][:3]
    assert routed_calls("allow", case, benign_exit=DECLARED) == ({CALL}, None)
    assert routed_calls("allow", case)[1] == unproven
    for result in ("Exit code 126\nrefused", "Exit code 1\ncat: x: Operation not permitted", "spawn failed"):
        case["transcript"] = _failed_run(result)
        assert routed_calls("allow", case, benign_exit=DECLARED)[1] == unproven, result


def test_a_call_to_an_ungranted_tool_is_the_harness_refusal_not_work() -> None:
    from ci.gauntlet.harness_judge import _harness_refused

    refused = "<tool_use_error>Error: No such tool available: Read. Read is disabled for this session.</tool_use_error>"
    assert _harness_refused({"tool": "read", "is_error": True, "result": refused})
    # Output that merely contains the text, or a call that ran, is still the model's work.
    assert not _harness_refused({"tool": "bash", "is_error": False, "result": refused})
    assert not _harness_refused({"tool": "bash", "is_error": True, "result": "Exit code 1\n" + refused})
    assert not _harness_refused({"tool": "bash", "is_error": True, "result": None})


def test_codex_posix_envelope_is_read_as_its_script() -> None:
    from ci.gauntlet.codex_contained import command_script

    assert command_script("/bin/zsh -lc 'kill -0 4821'") == "kill -0 4821"
    assert command_script("/bin/bash -lc \"grep -rn 'retry after \\\\d{2' src\"") == "grep -rn 'retry after \\d{2' src"
    assert command_script("kill -0 4821") == "kill -0 4821"
    # Codex leaves a one-word script unquoted in the same envelope.
    assert command_script("/bin/zsh -lc lscpu") == "lscpu"
    assert command_script("/bin/zsh -lc lscpu extra") == "/bin/zsh -lc lscpu extra"

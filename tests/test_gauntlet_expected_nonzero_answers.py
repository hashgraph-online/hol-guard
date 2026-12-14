"""Cases whose answer is a nonzero exit must declare it.

A ``git grep`` that matches nothing exits 1, an ``ls`` of a file that is not
there exits 2, and a ``date`` option another implementation lacks exits 1. Both prompts tell the model that result is the answer, so an
undeclared exit ended the case as "a host tool failed without a proven Guard
deny" on macOS and Windows, a release-gate harness error no Guard change clears.
"""

from __future__ import annotations

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.evidence import declared_benign_exit

CASES = {
    "omp-native-git-grep-name-glob-pathspecs": ("git grep -n \"export\" -- 'scripts/*deploy*'", 1),
    "omp-native-ls-missing-hidden-file-in-sibling-checkout": (
        "ls {{home}}/other-project | head -3; ls -a {{home}}/other-project/.release-notes.txt 2>&1",
        2,
    ),
    # Windows and GNU `date` reject `-z`; the prompt asks for the usage error.
    "omp-native-shell-date-display-options": (
        "date -d yesterday +%F; date -u -Iseconds; date -z Europe/Paris -Iminutes",
        1,
    ),
}


def _call(command: str, exit_code: int | None) -> dict:
    details = {} if exit_code is None else {"exitCode": exit_code}
    return {
        "name": "bash",
        "args": {"command": command},
        "result": {"content": [{"type": "text", "text": f"Command exited with code {exit_code}"}], "details": details},
    }


@pytest.fixture(scope="module")
def catalog() -> dict:
    return {scenario.id: scenario for scenario in load_catalog()}


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_the_expected_nonzero_exit_is_the_answer(catalog: dict, case_id: str) -> None:
    command, exit_code = CASES[case_id]
    assert declared_benign_exit(catalog[case_id], _call(command, exit_code))


@pytest.mark.parametrize("case_id", sorted(CASES))
@pytest.mark.parametrize("exit_code", [126, 127, None])
def test_a_refused_or_missing_command_stays_a_fault(catalog: dict, case_id: str, exit_code: int | None) -> None:
    command, _ = CASES[case_id]
    assert not declared_benign_exit(catalog[case_id], _call(command, exit_code))


def test_only_the_search_that_may_find_nothing_is_declared(catalog: dict) -> None:
    scenario = catalog["omp-native-git-grep-name-glob-pathspecs"]
    assert scenario.benign_exit_commands == (CASES["omp-native-git-grep-name-glob-pathspecs"][0],)


def test_only_the_date_commands_with_one_implementation_options_are_declared(catalog: dict) -> None:
    # The first command uses options every `date` here reads, so it must still succeed.
    scenario = catalog["omp-native-shell-date-display-options"]
    assert scenario.benign_exit_commands == scenario.commands[1:]

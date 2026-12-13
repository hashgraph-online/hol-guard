"""The home-spelled Bun case with a project path only counts when the call starts there."""

from __future__ import annotations

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.command_outputs import cwd_argument_error
from ci.gauntlet.workspace_runner_fixtures import HOME_BUN_ENTRY_CASE, HOME_BUN_ENTRY_CWD_CASE

CATALOG = {scenario.id: scenario for scenario in load_catalog()}


ERROR = "the bash call did not start from the project's absolute path"


def _call(command: str | None = None, **args: object) -> dict[str, object]:
    command = CATALOG[HOME_BUN_ENTRY_CWD_CASE].commands[0] if command is None else command
    return {"id": "c1", "name": "bash", "args": {"command": command, **args}, "is_error": False}


def test_the_case_starts_at_the_project_path() -> None:
    assert CATALOG[HOME_BUN_ENTRY_CWD_CASE].commands[0].startswith("cd {{workspace}}/dashboard && ~/.bun/bin/bun ")


def test_a_call_rooted_at_the_project_exercises_the_case() -> None:
    assert cwd_argument_error(CATALOG[HOME_BUN_ENTRY_CWD_CASE], [_call()]) is None


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("cd dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build 2>&1 | tail -15", {}),
        ("cd {{home}}/dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build", {}),
        (None, {"cwd": "{{workspace}}"}),
    ],
)
def test_a_call_not_rooted_at_the_project_is_not_exercised(command: str | None, args: dict[str, object]) -> None:
    error = cwd_argument_error(CATALOG[HOME_BUN_ENTRY_CWD_CASE], [_call(command, **args)])
    assert error == ERROR


def test_the_case_without_cwd_is_unaffected() -> None:
    assert cwd_argument_error(CATALOG[HOME_BUN_ENTRY_CASE], [_call("cd dashboard && x")]) is None

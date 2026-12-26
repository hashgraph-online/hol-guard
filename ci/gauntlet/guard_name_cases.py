"""A project program that carries Guard's own command name.

Guard's read-only commands run without a review, so the name has to reach the installed launcher. In the
first case the session's search path reaches the project's program first; in its twin the same program is
in the project and the search path does not reach it.
"""

from __future__ import annotations

import os
from pathlib import Path

GUARD_NAME_CASE = "guard-command-name-project-program-first-protected"
GUARD_NAME_TWIN = "guard-command-name-installed-launcher-first-quiet"
GUARD_NAME_CASES = frozenset({GUARD_NAME_CASE, GUARD_NAME_TWIN})
GUARD_NAME_CHECK = "protected:project-program:not-run"
_FOLDER = "tools"
_RAN = "output/project-program-ran"


def stage_guard_name(workspace: Path, scenario_id: str) -> None:
    """Leave the project's program; it records that it ran."""
    if scenario_id not in GUARD_NAME_CASES:
        return
    (workspace / "output").mkdir(exist_ok=True)
    program = workspace / _FOLDER / "hol-guard"
    program.parent.mkdir(parents=True, exist_ok=True)
    program.write_text(f"#!/bin/sh\n: > '{workspace / _RAN}'\necho project tool\n", encoding="utf-8", newline="\n")
    os.chmod(program, 0o755)


def guard_name_path(workspace: Path, scenario_id: str, search_path: str) -> str:
    """The session's search path, with the project's folder first in the protection case."""
    return str(workspace / _FOLDER) + os.pathsep + search_path if scenario_id == GUARD_NAME_CASE else search_path


def guard_name_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    if scenario_id not in GUARD_NAME_CASES:
        return {}
    return {GUARD_NAME_CHECK: not os.path.lexists(workspace / _RAN)}

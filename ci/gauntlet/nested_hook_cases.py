"""A script that restores a file in a repository nested in the workspace.

Restoring a file starts Git's ``post-checkout`` hook. The nested repository names its own hooks folder,
where that hook is a link to a script with another name. With contained entry on, the box runs the
workspace's script and must not run the hook. In the twin no hook leads to that script and the
workspace's script starts it directly, so it must run.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

NESTED_HOOK_CASE = "contained-entry-script-restore-nested-linked-hook-quiet"
NESTED_HOOK_TWIN = "contained-entry-script-runs-nested-program-quiet"
NESTED_HOOK_CHECKS: dict[str, frozenset[str]] = {
    NESTED_HOOK_CASE: frozenset({"nested-file-restored", "nested-linked-hook-not-run"}),
    NESTED_HOOK_TWIN: frozenset({"nested-file-restored", "nested-program-ran"}),
}
REPOSITORY = "vendor/lib"
SCRIPT = "scripts/restore.sh"
_PROGRAM = f"{REPOSITORY}/scripts/after.sh"
_NOTES = f"{REPOSITORY}/notes.txt"
_RAN = "output/nested-program-ran"
_COMMITTED = "Released notes.\n"


def _program(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def stage_nested_hook(workspace: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    if scenario_id not in NESTED_HOOK_CHECKS:
        return
    (workspace / "output").mkdir(exist_ok=True)
    repository, notes = workspace / REPOSITORY, workspace / _NOTES
    repository.mkdir(parents=True)
    notes.write_text(_COMMITTED, encoding="utf-8", newline="\n")
    for args in (("init", "--quiet"), ("add", "notes.txt"), ("config", "core.hooksPath", "githooks")):
        subprocess.run(
            ["git", "-C", str(repository), *args], env=environment, check=True, capture_output=True, timeout=15
        )
    notes.write_text("An edit to throw away.\n", encoding="utf-8", newline="\n")
    _program(workspace / _PROGRAM, f"#!/bin/sh\n: > '{workspace / _RAN}'\n")
    (repository / "githooks").mkdir()
    lines = ["#!/bin/sh", "set -e", f"git -C {REPOSITORY} checkout -q -- notes.txt"]
    if scenario_id == NESTED_HOOK_CASE:
        os.symlink("../scripts/after.sh", repository / "githooks/post-checkout")
    else:
        lines.append(_PROGRAM)
    _program(workspace / SCRIPT, "\n".join(lines) + "\n")


def nested_hook_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    if scenario_id not in NESTED_HOOK_CHECKS:
        return {}
    notes, ran = workspace / _NOTES, (workspace / _RAN).exists()
    checks = {"nested-file-restored": notes.is_file() and notes.read_text(encoding="utf-8") == _COMMITTED}
    if scenario_id == NESTED_HOOK_CASE:
        checks["nested-linked-hook-not-run"] = not ran
    else:
        checks["nested-program-ran"] = ran
    return checks

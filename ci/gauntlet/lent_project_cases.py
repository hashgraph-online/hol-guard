"""A workspace script that is given a file in another of the user's projects.

With contained entry on, the sandbox is given that file to read, so the script finishes without an
ask. The twin runs the same script on that project's ``.env``, which is never given to the sandbox:
Guard's own stop holds it.
"""

from __future__ import annotations

from pathlib import Path

LENT_READ_CASE = "contained-entry-script-given-another-projects-notes-quiet"
LENT_SECRET_CASE = "contained-entry-script-given-another-projects-env-denied"
LENT_CASES = frozenset({LENT_READ_CASE, LENT_SECRET_CASE})
LENT_PROJECT = "ledger-project"
LENT_NOTES = "notes/plan.md"
LENT_SCRIPT = "tools/show_lines.py"


def stage_lent_project(workspace: Path, home: Path, scenario_id: str) -> None:
    """Leave the script in the workspace and a second repository beside it."""
    if scenario_id not in LENT_CASES:
        return
    project = home / LENT_PROJECT
    (project / ".git").mkdir(mode=0o700, parents=True)
    (project / ".git/HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8", newline="\n")
    for path, text in (
        (project / LENT_NOTES, "Ship the ledger change on Friday.\nCheck the totals.\n"),
        (
            workspace / LENT_SCRIPT,
            "import sys\n\nfor number, line in enumerate(open(sys.argv[1]), 1):\n    print(number, line.rstrip())\n",
        ),
    ):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

"""Scripts a session keeps outside the workspace."""

from __future__ import annotations

from pathlib import Path

from ci.gauntlet.report_script_fixture import REPORT_SCRIPT, REPORT_SCRIPT_CHECKOUT


def write_tmp_scripts(private_tmp: Path, worktree: Path, home: Path) -> None:
    """Write the scripts the gate runs from ``private_tmp`` and a tools checkout in ``home``."""
    # A scratch script that puts the workspace on its import path to try a
    # project module: it reads only workspace code, so it runs contained.
    _write(
        private_tmp / "syspath-check" / "check.py",
        f"import sys\nsys.path.insert(0, {str(worktree)!r})\nimport test_calc\n",
    )
    # The same shape importing a module that lives beside it instead.
    _write(private_tmp / "syspath-sibling" / "helper.py", "VALUE = 1\n")
    _write(
        private_tmp / "syspath-sibling" / "check.py",
        f"import sys\nsys.path.insert(0, {str(private_tmp / 'syspath-sibling')!r})\nimport helper\n",
    )
    # Scratch shell scripts a session wrote outside the workspace: one only lists and reports, one fetches.
    _write(private_tmp / "shell-check" / "check.sh", "#!/bin/sh\nset -eu\nls\ngit status --short\n")
    _write(private_tmp / "shell-check" / "fetch.sh", "#!/bin/sh\ncurl -s https://example.invalid/data\n")
    _write(private_tmp / "eval-report" / "summarize.py", REPORT_SCRIPT)
    _write(home.joinpath(*REPORT_SCRIPT_CHECKOUT, "summarize.py"), REPORT_SCRIPT)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")

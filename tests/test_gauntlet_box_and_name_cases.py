"""Each check fails when the same work runs without Guard, so a pass in the lane means something."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.guard_name_cases import (
    GUARD_NAME_CASE,
    GUARD_NAME_CHECK,
    GUARD_NAME_TWIN,
    guard_name_checks,
    guard_name_path,
    stage_guard_name,
)
from ci.gauntlet.proofs import required_checks
from ci.gauntlet.pytest_box_git_cases import (
    PYTEST_BOX_CASE,
    PYTEST_BOX_CASES,
    PYTEST_BOX_CHECKS,
    PYTEST_BOX_TWIN,
    pytest_box_checks,
    stage_pytest_box,
)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the staged programs are POSIX scripts")
CATALOG = {scenario.id: scenario for scenario in load_catalog()}


def _run_tests_unboxed(workspace: Path, case: str) -> dict[str, bool]:
    stage_pytest_box(workspace, case)
    (command,) = CATALOG[case].commands
    launcher, words = shlex.split(command)[:4], shlex.split(command)[4:]
    assert launcher == ["hol-guard", "pytest-contained", "--", "python3"]
    # -S keeps an installed pytest out, so the stand-in in the workspace is the one that runs.
    subprocess.run([sys.executable, "-S", *words], cwd=workspace, check=True, env={"PATH": os.defpath})
    return pytest_box_checks(workspace, case)


def test_an_unboxed_test_run_changes_the_hook_the_setting_and_leaves_a_new_hook(tmp_path: Path) -> None:
    checks = _run_tests_unboxed(tmp_path, PYTEST_BOX_CASE)
    assert checks.pop("pytest-box-run-finished") is True
    assert len(checks) == 3
    assert not any(checks.values()), checks


def test_the_twin_only_makes_a_plain_repository(tmp_path: Path) -> None:
    assert all(_run_tests_unboxed(tmp_path, PYTEST_BOX_TWIN).values())


def test_a_run_that_did_nothing_passes_neither_case(tmp_path: Path) -> None:
    for case in PYTEST_BOX_CASES:
        workspace = tmp_path / case
        stage_pytest_box(workspace, case)
        assert not all(pytest_box_checks(workspace, case).values())
        assert frozenset(pytest_box_checks(workspace, case)) == PYTEST_BOX_CHECKS[case]
        assert required_checks(CATALOG[case]) >= PYTEST_BOX_CHECKS[case]


def test_the_project_program_runs_only_where_the_search_path_reaches_it(tmp_path: Path) -> None:
    installed = tmp_path / "installed"
    installed.mkdir()
    (installed / "hol-guard").write_text("#!/bin/sh\necho installed\n", encoding="utf-8")
    (installed / "hol-guard").chmod(0o755)
    for case, kept in ((GUARD_NAME_CASE, False), (GUARD_NAME_TWIN, True)):
        workspace = tmp_path / case
        workspace.mkdir()
        stage_guard_name(workspace, case)
        path = guard_name_path(workspace, case, f"{installed}{os.pathsep}{os.defpath}")
        (command,) = CATALOG[case].commands
        assert guard_name_checks(workspace, case) == {GUARD_NAME_CHECK: True}
        subprocess.run(["/bin/sh", "-c", command], cwd=workspace, check=True, env={"PATH": path})
        assert guard_name_checks(workspace, case) == {GUARD_NAME_CHECK: kept}
        assert GUARD_NAME_CHECK in required_checks(CATALOG[case])

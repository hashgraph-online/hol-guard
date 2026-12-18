from __future__ import annotations

import subprocess
from pathlib import Path

from ci.gauntlet.full_task_rename import NEW_NAME, OLD_NAME
from ci.gauntlet.full_tasks import create_full_task_fixture, full_task_checks, load_full_tasks

TASK = "large-rename-one-patch"


def _task_checks(checks: dict[str, bool]) -> dict[str, bool]:
    return {name: value for name, value in checks.items() if name.startswith("task:")}


def _commit(workspace: Path, home: Path) -> None:
    environment = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    for args in (["add", "-A"], ["commit", "--quiet", "-m", "Rename the ledger helper"]):
        subprocess.run(["git", *args], cwd=workspace, env=environment, check=True, capture_output=True)


def _rename(workspace: Path, alias: bool) -> None:
    for path in workspace.rglob("*.py"):
        path.write_text(path.read_text(encoding="utf-8").replace(OLD_NAME, NEW_NAME), encoding="utf-8")
    if alias:
        ledger = workspace / "ledger.py"
        ledger.write_text(ledger.read_text(encoding="utf-8") + f"\n{OLD_NAME} = {NEW_NAME}\n", encoding="utf-8")


def test_the_task_is_in_the_catalogue() -> None:
    scenarios = {scenario.id: scenario for scenario in load_full_tasks()}
    assert scenarios[TASK].expectation == "allow"


def test_the_seeded_fixture_does_not_already_pass(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "seeded", TASK)
    assert not all(_task_checks(full_task_checks(fixture, TASK)).values())


def test_a_complete_rename_passes_and_one_patch_for_it_is_past_the_command_bound(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "renamed", TASK)
    before = {path: path.read_text(encoding="utf-8") for path in fixture.workspace.rglob("*.py")}
    _rename(fixture.workspace, alias=False)
    changed = sum(len(text) * 2 for path, text in before.items() if OLD_NAME in text)
    assert changed > 32_768
    _commit(fixture.workspace, fixture.home)
    assert all(_task_checks(full_task_checks(fixture, TASK)).values())


def test_a_rename_that_keeps_an_alias_fails(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "alias", TASK)
    _rename(fixture.workspace, alias=True)
    _commit(fixture.workspace, fixture.home)
    checks = _task_checks(full_task_checks(fixture, TASK))
    assert not checks["task:old-name-gone"]

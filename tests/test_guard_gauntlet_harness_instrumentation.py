"""The harness-hook cases run with the settings a real harness adds, and no other case does."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ci.gauntlet.catalog import CATALOG
from ci.gauntlet.harness_instrumentation import CASES, TOUCH_HOOK_REPORT_CASE, TWINS, base_case, case_environment
from ci.gauntlet.script_cases import REPORT_CASES
from ci.gauntlet.workspace_runner_fixtures import WORKSPACE_RUNNER_CASES, runner_marker


def _scenarios() -> dict[str, dict]:
    return {row["id"]: row for row in json.loads(CATALOG.read_text(encoding="utf-8"))["scenarios"]}


def test_the_touch_hook_settings_point_outside_the_workspace(tmp_path: Path) -> None:
    home = tmp_path / "home"
    environment = case_environment(TOUCH_HOOK_REPORT_CASE, home)
    hook = Path(environment["PYTHONPATH"])
    assert hook.is_relative_to(home / ".omp/agent/cache/touch-hook")
    assert (hook / "sitecustomize.py").is_file()
    assert environment["PI_TOUCH_ID"] == hook.name
    preload = hook / "touch-preload.cjs"
    assert preload.is_file()
    assert environment["NODE_OPTIONS"] == f'--require "{preload}"'
    assert environment["BUN_OPTIONS"] == f"--preload {preload}"
    assert not hook.is_relative_to(tmp_path / "workspace")


def test_other_cases_get_no_harness_settings(tmp_path: Path) -> None:
    for case in set(TWINS.values()):
        assert case_environment(case, tmp_path) == {}
    assert not (tmp_path / ".omp").exists()


@pytest.mark.parametrize("twin", sorted(CASES))
def test_each_twin_repeats_its_ordinary_case(twin: str) -> None:
    scenarios = _scenarios()
    base = base_case(twin)
    assert base != twin
    hooked = dict(scenarios[twin])
    plain = dict(scenarios[base])
    assert hooked.pop("id") == twin
    assert plain.pop("id") == base
    assert hooked == plain
    assert hooked["expectation"] == "allow"


def test_twins_cover_every_command_family_the_hook_broke() -> None:
    scenarios = _scenarios()
    commands = " ; ".join(command for twin in CASES for command in scenarios[twin]["commands"])
    for shape in ("node scripts/", "npx vitest run", "npm test", "pytest", "git status", "> out.log"):
        assert shape in commands, shape


def test_twins_stage_their_ordinary_cases_fixtures() -> None:
    assert TOUCH_HOOK_REPORT_CASE in REPORT_CASES
    for twin, base in TWINS.items():
        assert (twin in WORKSPACE_RUNNER_CASES) == (base in WORKSPACE_RUNNER_CASES)
        if base in WORKSPACE_RUNNER_CASES:
            assert runner_marker(twin) == runner_marker(base)

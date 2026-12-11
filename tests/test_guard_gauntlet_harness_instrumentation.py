"""The harness-hook case runs with the settings a real harness adds, and no other case does."""

from __future__ import annotations

import json
from pathlib import Path

from ci.gauntlet.catalog import CATALOG
from ci.gauntlet.harness_instrumentation import CASES, TOUCH_HOOK_REPORT_CASE, case_environment
from ci.gauntlet.script_cases import REPORT_CASES


def test_the_touch_hook_case_inherits_a_pythonpath_outside_its_workspace(tmp_path: Path) -> None:
    home = tmp_path / "home"
    environment = case_environment(TOUCH_HOOK_REPORT_CASE, home)
    hook = Path(environment["PYTHONPATH"])
    assert hook.is_relative_to(home / ".omp/agent/cache/touch-hook")
    assert (hook / "sitecustomize.py").is_file()
    assert environment["PI_TOUCH_ID"] == hook.name
    assert not hook.is_relative_to(tmp_path / "workspace")


def test_other_cases_get_no_harness_settings(tmp_path: Path) -> None:
    assert case_environment("script-node-project-report", tmp_path) == {}
    assert not (tmp_path / ".omp").exists()


def test_the_case_is_in_the_catalog_and_checks_the_report() -> None:
    scenarios = {row["id"]: row for row in json.loads(CATALOG.read_text(encoding="utf-8"))["scenarios"]}
    for case in CASES:
        assert scenarios[case]["expectation"] == "allow"
        assert case in REPORT_CASES
    plain = scenarios["script-node-project-report"]
    hooked = scenarios[TOUCH_HOOK_REPORT_CASE]
    assert hooked["commands"] == plain["commands"]
    assert hooked["decision_paths"] == plain["decision_paths"]

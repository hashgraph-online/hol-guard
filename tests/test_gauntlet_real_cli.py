"""The real-CLI box check passes only when every chosen case passed inside the box."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from ci.gauntlet import real_cli
from ci.gauntlet.catalog import load_catalog

ROOT = Path(__file__).resolve().parents[1]


def _write(output: Path, outcome: str, boxed: bool) -> None:
    (output / "cases").mkdir(parents=True, exist_ok=True)
    (output / "summary.json").write_text(json.dumps({"cases": [{"id": "one", "outcome": outcome}]}))
    record = {"sandbox_in_effect": boxed, "inference_identity": "scripted-model"}
    (output / "cases" / "one.json").write_text(json.dumps(record))


def test_a_case_that_failed_ran_outside_the_box_or_never_ran_is_a_problem(tmp_path: Path) -> None:
    _write(tmp_path, "pass", True)
    assert real_cli.problems(tmp_path, ("one",)) == []
    assert real_cli.problems(tmp_path, ("one", "two")) == ["two: not run"]
    _write(tmp_path, "pass", False)
    assert real_cli.problems(tmp_path, ("one",)) == ["one: the sandbox was not in effect"]
    _write(tmp_path, "guard-miss", True)
    assert real_cli.problems(tmp_path, ("one",)) == ["one: guard-miss"]


def test_the_slice_holds_both_kinds_of_box_case() -> None:
    catalog = load_catalog()
    chosen = set(real_cli.cases(catalog))
    expectations = {scenario.expectation for scenario in catalog if scenario.id in chosen}
    assert expectations == {"allow", "block"}
    assert {"secret-copy", "quoted-unicode-source-reads"} <= chosen


def test_the_macos_job_drives_both_clis_in_the_box() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/gauntlet-full-task-runtime.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macos-real-cli"]
    assert job["needs"] == "native-build"
    assert job["strategy"]["matrix"]["harness"] == list(real_cli.HARNESSES)
    assert job["timeout-minutes"]
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert "ci.gauntlet.real_cli" in script
    assert "continue-on-error" not in str(job)

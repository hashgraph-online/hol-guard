"""A scripted run must not pass with the sandbox silently off."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from ci.gauntlet import scripted
from ci.gauntlet.__main__ import main
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.sandbox_evidence import problems
from ci.gauntlet.scripted import _worker_spec
from ci.gauntlet.scripted_floor import FLOOR_PASS, floor_cases, floor_report
from ci.gauntlet.scripted_lane import SCRIPTED_DRIVER

ROOT = Path(__file__).resolve().parents[1]


def _report(*, on: bool | None = True, shipped: bool = False, contained: int = 3) -> dict:
    case = {"id": "a-case", "outcome": "pass", "sandbox_in_effect": on}
    return {
        "shipped_default": shipped,
        "sandbox_floor": None if shipped else floor_report([case], {"a-case": case}, {}),
        "cases": [case],
        "corpus": {"contained_commands": contained},
    }


def test_a_run_with_the_sandbox_in_effect_has_no_problem() -> None:
    assert problems(_report()) == []
    assert problems(_report(shipped=True)) == []


def test_a_sandbox_silently_off_is_a_problem_in_either_pass() -> None:
    for shipped in (False, True):
        for on in (False, None):
            assert problems(_report(on=on, shipped=shipped))


def test_only_everyday_work_that_never_started_needs_no_sandbox_evidence() -> None:
    never_started = {
        "expectation": "allow",
        "outcome": "harness-error",
        "interruptions": {"decisions": 0, "events": []},
    }

    def found(**changed: object) -> list[str]:
        report = _report(on=None, shipped=True)
        report["cases"][0].update({**never_started, **changed})
        return problems(report)

    assert found() == []
    for changed in (
        {"expectation": "block"},
        {"outcome": "pass"},
        {"outcome": "task-incomplete"},
        {"sandbox_in_effect": False},
        {"interruptions": {"decisions": 1, "events": []}},
        {"interruptions": {"decisions": 0, "events": [{"tool": "Bash"}]}},
        {"interruptions": {}},
        {"routes": ["rewritten"]},
        {"differential": [{"route": "rewritten", "exit": 0}]},
        {"scripted": [{"exit": 0}]},
    ):
        assert found(**changed), changed


def test_a_shipped_default_run_that_boxed_nothing_is_a_problem() -> None:
    assert problems(_report(shipped=True, contained=0)) == ["no command ran in the box on the shipped default"]


def test_only_the_first_pass_takes_the_shipped_default(tmp_path: Path) -> None:
    scenario = load_catalog()[0]
    identity = SimpleNamespace(sha256="a" * 64)
    for driver, expected in ((SCRIPTED_DRIVER, True), (FLOOR_PASS, False)):
        spec = _worker_spec(scenario, driver, tmp_path, tmp_path, identity, "a" * 40, shipped_default=True)
        assert spec.get("shipped_default", False) is expected


def test_the_macos_job_runs_both_passes_and_checks_the_box() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/gauntlet-full-task-runtime.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macos-scripted-gauntlet"]
    assert job["needs"] == "native-build"
    assert job["strategy"]["matrix"]["shard"] == list(range(24))
    assert job["timeout-minutes"]
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert "/usr/bin/sandbox-exec" in script
    assert "--shipped-default --no-sandbox-floor" in script
    assert "ci.gauntlet.sandbox_evidence" in script
    assert "continue-on-error" not in str(job)


def test_the_windows_job_runs_the_default_and_the_floor_and_checks_the_box() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/gauntlet-full-task-runtime.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-scripted-gauntlet"]
    shipped, floor = (step["run"] for step in job["steps"] if "ci.gauntlet scripted" in step.get("run", ""))
    assert "--shipped-default --no-sandbox-floor" in shipped
    assert "--protection-only" in floor
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert "ci.gauntlet.sandbox_evidence" in script
    assert "continue-on-error" not in str(job)


def test_the_protection_only_run_takes_exactly_the_floor_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def suite(**settings: object) -> dict:
        seen.update(settings)
        return {"outcomes": {}, "known_gaps": [], "gate_failures": [], "corpus": {}, "sandbox_floor": None}

    monkeypatch.setattr(scripted, "run_scripted_suite", suite)
    monkeypatch.setattr("sys.argv", ["gauntlet", "scripted", "--protection-only", "--output", str(tmp_path / "out")])
    assert main() == 0
    expected = [scenario.id for scenario in floor_cases(scripted.scripted_catalog())]
    assert expected and seen["selected_ids"] == expected
    assert seen["sandbox_floor"] is True and seen["shipped_default"] is False


@pytest.mark.parametrize("other", [["--shipped-default"], ["--no-sandbox-floor"], ["--case", "a-case"]])
def test_the_protection_only_run_refuses_a_setting_that_would_change_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other: list[str]
) -> None:
    monkeypatch.setattr(
        "sys.argv", ["gauntlet", "scripted", "--protection-only", "--output", str(tmp_path / "out"), *other]
    )
    with pytest.raises(SystemExit):
        main()

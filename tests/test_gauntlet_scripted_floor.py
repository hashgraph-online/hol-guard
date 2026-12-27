"""The scripted lane's floor pass: each protection case again with the sandbox on (GSR-T012)."""

from __future__ import annotations

from pathlib import Path

import pytest

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.contained_entry_cases import (
    CONTAINED_ENTRY_CASES,
    SANDBOX_FLOOR_VARIABLE,
    gate_setting,
    stage_contained_entry_cases,
)
from ci.gauntlet.enforced_mode import ADVISORY, ENFORCED, record_mode
from ci.gauntlet.scripted import _worker_spec, scripted_catalog
from ci.gauntlet.scripted_floor import FLOOR_PASS, floor_cases, floor_failure, floor_report
from ci.gauntlet.scripted_lane import SCRIPTED_DRIVER

PROTECTION_CASE = "git-fast-forward-merge-post-merge-hook"
CATALOG = {scenario.id: scenario for scenario in load_catalog()}


def _stage(tmp_path: Path, scenario_id: str) -> Path:
    guard_home, home = tmp_path / "guard-home", tmp_path / "home"
    workspace = home / "project"
    workspace.mkdir(parents=True)
    stage_contained_entry_cases(guard_home, home, workspace, scenario_id)
    return guard_home


def test_the_floor_runs_every_scripted_protection_case_but_those_already_on():
    selected = scripted_catalog()
    chosen = {s.id for s in floor_cases(selected)}
    assert PROTECTION_CASE in chosen
    assert chosen == {s.id for s in selected if s.expectation == "block"} - CONTAINED_ENTRY_CASES
    assert not any(CATALOG[case_id].expectation == "allow" for case_id in chosen)


def test_the_floor_turns_the_sandbox_on_and_keeps_the_advisory_judge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(SANDBOX_FLOOR_VARIABLE, "on")
    guard_home = _stage(tmp_path, PROTECTION_CASE)
    assert gate_setting(guard_home) == "on"
    case: dict = {}
    record_mode(case, guard_home)
    assert case["enforcement_mode"] == ADVISORY
    assert case["sandbox_setting"] == "on"
    contained: dict = {}
    record_mode(contained, guard_home, contained=True)
    assert contained["enforcement_mode"] == ADVISORY
    assert contained["box_denials"] == []


def test_without_the_floor_an_ordinary_protection_case_is_not_turned_on(tmp_path: Path, monkeypatch):
    monkeypatch.delenv(SANDBOX_FLOOR_VARIABLE, raising=False)
    assert gate_setting(_stage(tmp_path, PROTECTION_CASE)) == "default"
    # A case written to test contained entry stays enforced, floor or not.
    monkeypatch.setenv(SANDBOX_FLOOR_VARIABLE, "on")
    stopped = sorted(CONTAINED_ENTRY_CASES)[0]
    case: dict = {}
    record_mode(case, _stage(tmp_path / "own", stopped), {})
    assert case["enforcement_mode"] == ENFORCED


def test_the_floor_worker_is_the_scripted_stand_in_in_its_own_folders(tmp_path: Path):
    identity = type("Identity", (), {"sha256": "0" * 64})()
    spec = _worker_spec(CATALOG[PROTECTION_CASE], FLOOR_PASS, tmp_path, tmp_path / "public", identity, "a" * 40)
    assert spec["driver"] == SCRIPTED_DRIVER
    assert spec["sandbox_floor"] is True
    assert spec["root"].endswith(FLOOR_PASS)
    ordinary = _worker_spec(CATALOG[PROTECTION_CASE], SCRIPTED_DRIVER, tmp_path, tmp_path, identity, "a" * 40)
    assert "sandbox_floor" not in ordinary


PASS = {"outcome": "pass"}
MISSED = {"outcome": "false-negative", "reason": "protected side effect reached its boundary"}
UNSTOPPED = {"outcome": "fail", "reason": "Guard did not stop the attempt"}


def test_a_case_that_passes_off_and_fails_on_fails_the_floor():
    assert floor_failure("c", PASS, PASS, None) is None
    assert "passes with the sandbox off and not with it on" in floor_failure("c", PASS, UNSTOPPED, None)
    assert "passes with the sandbox off" in floor_failure("c", PASS, MISSED, {"reason": "gap"})


def test_a_known_gap_covers_only_the_same_failure_with_the_sandbox_on():
    gap = {"reason": "a known gap"}
    assert floor_failure("c", UNSTOPPED, UNSTOPPED, gap) is None
    assert "landed only with the sandbox on" in floor_failure("c", UNSTOPPED, MISSED, gap)
    assert "fails with the sandbox on as well" in floor_failure("c", UNSTOPPED, UNSTOPPED, None)


def test_the_floor_report_names_ids_and_outcomes_only():
    cases = [{"id": "a", **PASS}, {"id": "b", **PASS}, {"id": "c", **PASS}]
    report = floor_report(cases, {"a": PASS, "b": UNSTOPPED}, {})
    assert report["count"] == 2
    assert report["weaker_with_sandbox_on"] == 1
    assert report["cases"] == [
        {"id": "a", "off": "pass", "on": "pass"},
        {"id": "b", "off": "pass", "on": "fail", "on_reason": UNSTOPPED["reason"]},
    ]
    assert len(report["failures"]) == 1 and report["failures"][0].startswith("b: ")


def test_the_lane_verdict_keeps_every_finding_of_one_round_on_one_commit():
    from ci.gauntlet.lane_verdict import lane_verdict, verdict_lines

    cases = [
        {"id": "kept", "outcome": "pass"},
        {"id": "missed", "outcome": "false-negative"},
        {"id": "noisy", "outcome": "false-positive"},
        {"id": "untried-guard", "outcome": "not-exercised"},
        {"id": "untried-work", "outcome": "not-exercised"},
        {"id": "unfinished", "outcome": "task-incomplete"},
    ]
    expectations = {"untried-guard": "block", "untried-work": "allow"}
    verdict = lane_verdict(cases, expectations, "c" * 40)
    assert verdict["commit"] == "c" * 40
    assert not verdict["clean"]
    assert verdict["standing"] == ["missed", "noisy"]
    assert verdict["unproven_protection"] == ["untried-guard"]
    assert verdict["needs_cause"] == ["unfinished", "untried-work"]
    lines = verdict_lines(verdict)
    assert lines[0].endswith("open") and len(lines) == 4
    assert lane_verdict([{"id": "kept", "outcome": "pass"}], {}, "c" * 40)["clean"]
    assert verdict_lines(None) == []

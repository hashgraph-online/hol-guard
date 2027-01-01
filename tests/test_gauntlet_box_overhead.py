"""The box-entry overhead report and its regression gate (GSR-T021, T022, T026, T027)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import box_overhead as bo
from ci.gauntlet import stage_times as st


def _summary(platform: str, overheads: list[int]) -> dict[str, Any]:
    rows = [
        {"route": "rewritten", "verdict": "same", "duration_ms": 100 + extra, "host_duration_ms": 100}
        for extra in overheads
    ]
    return {"platform": platform, "cases": [{"id": "ordinary-case", "differential": rows}]}


def _baseline(p50: int | None = 100, p95: int | None = 200) -> dict[str, Any]:
    return {
        "schema": bo.BASELINE_SCHEMA,
        "target_p95_ms": 30,
        "margin": {"ratio": 1.5, "slack_ms": 50},
        "platforms": {"linux": {"p50_ms": p50, "p95_ms": p95, "recorded": "test"}, "darwin": {}},
    }


def test_the_shipped_baseline_loads_and_keeps_the_target() -> None:
    baseline = bo.load_baseline()
    assert baseline["target_p95_ms"] == 30
    assert set(baseline["platforms"]) == {"linux", "darwin", "windows"}
    # Every platform is held to a recorded number, not only told about the target.
    for recorded in baseline["platforms"].values():
        assert type(recorded["p50_ms"]) is int
        assert type(recorded["p95_ms"]) is int


def test_a_shipped_baseline_that_moves_the_target_is_refused(tmp_path: Path) -> None:
    moved = {**_baseline(), "target_p95_ms": 500}
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(moved), encoding="utf-8")
    with pytest.raises(ValueError, match="30 ms"):
        bo.load_baseline(path)


def test_overhead_is_box_minus_host_over_commands_that_behaved_the_same() -> None:
    summary = _summary("linux", [10, 20, 30])
    summary["cases"][0]["differential"] += [
        {"route": "rewritten", "verdict": "box-failed", "duration_ms": 9000, "host_duration_ms": 1},
        {"route": "allowed", "verdict": "same", "duration_ms": 9000, "host_duration_ms": 1},
        {"route": "rewritten", "verdict": "same", "duration_ms": None, "host_duration_ms": 1},
    ]
    assert bo.overheads([summary], "linux") == [10, 20, 30]


def test_shards_of_another_platform_are_refused() -> None:
    with pytest.raises(ValueError, match="darwin"):
        bo.overheads([_summary("darwin", [1])], "linux")


def test_a_run_inside_the_margin_passes_and_one_past_it_fails() -> None:
    inside = bo.build_report([_summary("linux", [120] * 25)], "linux", _baseline())
    assert inside["failures"] == []
    assert not inside["meets_target"]
    assert inside["gap_to_target_ms"] == 90
    past = bo.build_report([_summary("linux", [400] * 25)], "linux", _baseline())
    assert any("p50_ms 400" in failure for failure in past["failures"])
    assert any("p95_ms 400" in failure for failure in past["failures"])


def test_a_listed_launch_has_its_own_limit_and_any_other_slow_one_still_fails() -> None:
    def summary(listed: int, other: int) -> dict[str, Any]:
        rows = [
            {"index": index, "route": "rewritten", "verdict": "same", "duration_ms": added, "host_duration_ms": 0}
            for index, added in enumerate([listed] * 5 + [other] * 25)
        ]
        return {"platform": "linux", "cases": [{"id": "slow-case", "differential": rows}]}

    baseline = _baseline()
    baseline["platforms"]["linux"]["listed_launches"] = {
        "p50_ms": 1000,
        "p95_ms": 2000,
        "recorded": "test",
        "commands": [f"slow-case:{index}" for index in range(5)],
    }
    report = bo.build_report([summary(1400, 120)], "linux", baseline)
    assert report["failures"] == []
    assert (report["commands"], report["listed_launches"]["commands"]) == (25, 5)
    assert "Launches with their own limit: 5" in bo.render(report)
    slow_listed = bo.build_report([summary(9000, 120)], "linux", baseline)
    assert [f for f in slow_listed["failures"] if not f.startswith("listed launches")] == []
    assert len(slow_listed["failures"]) == 2
    slow_other = bo.build_report([summary(1400, 1400)], "linux", baseline)
    assert slow_other["failures"] and not any(f.startswith("listed") for f in slow_other["failures"])


def test_the_limit_needs_both_the_ratio_and_the_slack() -> None:
    margin = {"ratio": 1.5, "slack_ms": 50}
    assert bo.limit(10, margin) == 60
    assert bo.limit(200, margin) == 300


def test_too_few_timed_commands_fail_the_gate() -> None:
    report = bo.build_report([_summary("linux", [1, 2, 3])], "linux", _baseline())
    assert any("needs" in failure for failure in report["failures"])


def test_a_platform_without_a_recorded_baseline_reports_without_failing_on_the_number() -> None:
    report = bo.build_report([_summary("linux", [5000] * 25)], "linux", _baseline(None, None))
    assert report["failures"] == []
    assert report["limits"] == {"p50_ms": None, "p95_ms": None}


def test_a_met_target_is_reported_as_met() -> None:
    report = bo.build_report([_summary("linux", [10] * 25)], "linux", _baseline(10, 20))
    assert report["meets_target"] is True
    assert report["gap_to_target_ms"] == 0


def _shard(index: int, count: int, overheads: list[int]) -> dict[str, Any]:
    return {**_summary("linux", overheads), "shard": [index, count]}


def test_a_partial_set_of_shards_cannot_pass() -> None:
    whole = [_shard(index, 3, [10] * 10) for index in range(3)]
    assert not bo.build_report(whole, "linux", _baseline())["failures"]
    partial = bo.build_report(whole[:2], "linux", _baseline())
    assert any("every shard" in failure for failure in partial["failures"])
    repeated = bo.build_report([whole[0], whole[0], whole[2]], "linux", _baseline())
    assert any("every shard" in failure for failure in repeated["failures"])


def test_the_command_exits_nonzero_on_a_regression(tmp_path: Path) -> None:
    summary = tmp_path / "summary.json"
    summary.write_text(json.dumps(_summary("linux", [900] * 25)), encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(_baseline()), encoding="utf-8")
    report = tmp_path / "report.json"
    code = bo.main(["--platform", "linux", "--baseline", str(baseline), "--report", str(report), str(summary)])
    assert code == 1
    assert json.loads(report.read_text(encoding="utf-8"))["failures"]


def _store(home: Path, payloads: list[Any]) -> None:
    home.mkdir()
    connection = sqlite3.connect(home / st.STORE_FILE)
    connection.execute("create table guard_events (event_name text, occurred_at text, payload_json text)")
    for index, payload in enumerate(payloads):
        connection.execute(
            "insert into guard_events values ('contained_run_finished', ?, ?)", (f"2026-12-21T00:00:0{index}Z", payload)
        )
    connection.commit()
    connection.close()


def test_a_store_path_with_uri_characters_is_still_read(tmp_path: Path) -> None:
    home = tmp_path / "run #1 ?x%41"
    _store(home, [json.dumps({"stages": {"spawn": {"count": 1, "micros": 5000}}})])
    assert st.read_stage_times(home) == [{"spawn": 5000}]


def test_stage_times_are_read_back_per_run(tmp_path: Path) -> None:
    run = {"stages": {"decision": {"count": 1, "micros": 4000}, "spawn": {"count": 2, "micros": 900}}}
    _store(tmp_path / "home", [json.dumps(run), json.dumps({"no": "stages"}), '{"stages": not json'])
    assert st.read_stage_times(tmp_path / "home") == [{"decision": 4000, "spawn": 900}]


def test_a_linux_box_is_ranked_by_step_and_keeps_counts_and_fixed_words_only(tmp_path: Path) -> None:
    facts = {"preparations": 1, "mapped_files": 90, "mapped_bytes": 4096, "runtime_roots": ["usr_local"]}
    stages = {"box_system_index": {"count": 1, "micros": 3_000_000}, "spawn": {"count": 1, "micros": 900}}
    extra = {**facts, "runtime_roots": ["usr_local", "/synthetic/folder"], "folder": "/synthetic/folder"}
    _store(tmp_path / "home", [json.dumps({"stages": stages, "box_facts": extra})])
    rows = st.read_stage_times(tmp_path / "home")
    assert rows == [{"box_system_index": 3_000_000, "spawn": 900, "box_facts": facts}]
    ranking = st.rank_stages([{"box_stages": rows}])
    assert (ranking[0]["stage"], ranking[0]["p50_ms"]) == ("box_system_index", 3000.0)
    assert "box_facts" not in [row["stage"] for row in ranking]


def test_every_run_of_a_case_is_waited_for_and_a_refused_one_only_so_long(tmp_path: Path) -> None:
    home = tmp_path / "home"
    row = json.dumps({"stages": {"spawn": {"count": 1, "micros": 5}}})
    _store(home, [row])

    def second_record(_seconds: float) -> None:
        connection = sqlite3.connect(home / st.STORE_FILE)
        connection.execute(
            "insert into guard_events values ('contained_run_finished', '2026-12-21T00:00:09Z', ?)", (row,)
        )
        connection.commit()
        connection.close()

    assert st.await_stage_times(home, 2, sleep=second_record) == [{"spawn": 5}, {"spawn": 5}]
    assert len(st.await_stage_times(home, 3, timeout=0.0)) == 2


def test_a_missing_store_reads_as_no_rows(tmp_path: Path) -> None:
    assert st.read_stage_times(tmp_path / "nowhere") == []


def test_stages_are_ranked_by_cost() -> None:
    cases = [
        {"box_stages": [{"decision": 1000, "teardown": 9000}, {"decision": 3000, "teardown": 11000}]},
        {"box_stages": [{"spawn": 500}]},
    ]
    ranking = st.rank_stages(cases)
    assert [row["stage"] for row in ranking[:3]] == ["teardown", "decision", "spawn"]
    assert ranking[0]["p95_ms"] == 11.0
    assert ranking[-1]["p50_ms"] is None


def test_windows_is_measured_and_held_to_its_baseline(tmp_path: Path) -> None:
    recorded = bo.load_baseline()["platforms"]["windows"]
    slow = bo.limit(recorded["p95_ms"], bo.load_baseline()["margin"]) + 1
    for overhead, code in ((recorded["p50_ms"], 0), (slow, 1)):
        summary = tmp_path / f"summary-{code}.json"
        summary.write_text(json.dumps(_summary("windows", [overhead] * bo.MIN_COMMANDS)), encoding="utf-8")
        out = tmp_path / f"report-{code}.json"
        assert bo.main(["--platform", "windows", "--report", str(out), str(summary)]) == code
        report = json.loads(out.read_text(encoding="utf-8"))
        assert report["commands"] == bo.MIN_COMMANDS
        assert bool(report["failures"]) is bool(code)

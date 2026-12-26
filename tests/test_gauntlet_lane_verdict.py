"""Regression coverage for incomplete selected-case evidence in lane verdicts."""
from ci.gauntlet.lane_verdict import lane_verdict, verdict_lines


def test_missing_selected_protection_is_unproven():
    result = lane_verdict(
        iter([{"id": "ordinary", "outcome": "pass"}]),
        {"ordinary": "allow", "protected": "block"},
        "revision",
    )
    assert not result["clean"]
    assert result["unproven_protection"] == ["protected"]
    assert "Protection not proven: protected" in verdict_lines(result)


def test_missing_selected_ordinary_case_needs_cause():
    result = lane_verdict([], {"ordinary": "allow"}, "revision")
    assert not result["clean"]
    assert result["needs_cause"] == ["ordinary"]


def test_complete_passing_round_is_clean():
    result = lane_verdict(
        [{"id": "protected", "outcome": "pass"}], {"protected": "block"}, "revision"
    )
    assert result["clean"]


def test_missing_cases_do_not_replace_standing_findings():
    result = lane_verdict(
        [{"id": "observed", "outcome": "false-negative"}],
        {"observed": "block", "missing": "block"},
        "revision",
    )
    assert result["standing"] == ["observed"]
    assert result["unproven_protection"] == ["missing"]
    assert not result["clean"]

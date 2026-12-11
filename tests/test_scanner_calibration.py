"""Regression tests for the offline scanner calibration report."""

import json
from copy import deepcopy

import pytest

from scripts.scanner_calibration import compare_reports, run_calibration, summarize


@pytest.fixture(scope="module")
def report():
    return run_calibration()


def test_corpus_reports_labeled_outcomes_without_fixture_contents(report):
    cases = {case["id"]: case for case in report["cases"]}
    assert {case_id: case["outcome"] for case_id, case in cases.items()} == {
        "mcp-https": "true_negative",
        "mcp-http": "true_positive",
        "plugin-docs-only-mcp": "true_negative",
        "plugin-http-mcp": "true_positive",
        "plugin-read-only-workflow": "true_negative",
        "plugin-write-all-workflow": "true_positive",
        "skill-with-description": "true_negative",
        "skill-missing-description": "true_positive",
        "read-only-notes": "ambiguous",
        "mcp-missing-identity": "incomplete",
    }
    assert cases["mcp-missing-identity"]["confidence"] == "low"
    assert report["metrics"]["reproducibleCases"] == len(cases)
    assert report["metrics"]["correctnessByConfidence"]["medium"] == {"correct": 8, "labeled": 8}
    target_outcomes = [
        (item["rule"], item["surface"], item["outcomes"]) for item in report["metrics"]["byRuleAndSurface"]
    ]
    assert target_outcomes == [
        ("GITHUB_ACTIONS_WRITE_ALL", "codex", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "codex", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "mcp", {"true_negative": 1, "true_positive": 1}),
        ("SKILL_FRONTMATTER_INVALID", "skill", {"true_negative": 1, "true_positive": 1}),
    ]
    serialized = json.dumps(report)
    assert "scanner-fixture.invalid" not in serialized
    assert "/scanner-calibration-" not in serialized
    assert "Summarize user-supplied notes" not in serialized


def test_metrics_count_misses_and_exclude_unavailable_cases():
    def case(label, outcome):
        return {"label": label, "outcome": outcome, "confidence": "low", "reproducible": True}

    assert summarize([])["falsePositiveRate"] is None
    assert summarize([])["falseNegativeRate"] is None
    metrics = summarize(
        [
            case("benign", "true_negative"),
            case("benign", "false_positive"),
            case("vulnerable", "false_negative"),
            case("vulnerable", "unavailable"),
            case("ambiguous", "ambiguous"),
        ]
    )
    assert metrics["falsePositiveRate"] == 0.5
    assert metrics["falseNegativeRate"] == 1.0
    assert metrics["unavailableLabeledCases"] == 1
    assert metrics["correctnessByConfidence"]["low"] == {"correct": 1, "labeled": 3}


def test_comparison_reports_score_version_changes_and_rejects_mismatched_corpora(report):
    assert compare_reports(report, report) == {"cases": []}
    baseline = deepcopy(report)
    baseline["cases"][0].update(scoreVersion="security-score.previous", weightedScore=50)
    assert compare_reports(report, baseline) == {
        "cases": [{"id": "mcp-https", "changedFields": ["scoreVersion", "weightedScore"]}]
    }
    baseline["cases"].append(baseline["cases"][0])
    with pytest.raises(ValueError, match="each calibration case once"):
        compare_reports(report, baseline)
    baseline["corpusDigest"] = "other"
    with pytest.raises(ValueError, match="same calibration report schema and corpus"):
        compare_reports(report, baseline)

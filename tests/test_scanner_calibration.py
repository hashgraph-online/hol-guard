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
        "portable-plugin-https-mcp": "true_negative",
        "portable-plugin-http-mcp": "true_positive",
        "plugin-read-only-workflow": "true_negative",
        "plugin-write-all-workflow": "true_positive",
        "skill-with-description": "true_negative",
        "skill-missing-description": "true_positive",
        "read-only-notes": "ambiguous",
        "mcp-missing-identity": "incomplete",
    }
    assert cases["mcp-missing-identity"]["confidence"] == "low"
    assert report["metrics"]["reproducibleCases"] == len(cases)
    confidence_counts = report["metrics"]["correctnessByConfidence"].values()
    assert sum(bucket["correct"] for bucket in confidence_counts) == 10
    assert sum(bucket["labeled"] for bucket in confidence_counts) == 10
    target_outcomes = [
        (item["rule"], item["surface"], item["outcomes"]) for item in report["metrics"]["byRuleAndSurface"]
    ]
    assert target_outcomes == [
        ("GITHUB_ACTIONS_WRITE_ALL", "codex", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "agent-plugins", {"true_negative": 1, "true_positive": 1}),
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


def test_comparison_reports_score_version_changes_and_rejects_duplicate_cases(report):
    assert compare_reports(report, report) == {"cases": []}
    baseline = deepcopy(report)
    baseline["cases"][0].update(scoreVersion="security-score.previous", weightedScore=50)
    assert compare_reports(report, baseline) == {
        "cases": [{"id": "mcp-https", "changedFields": ["scoreVersion", "weightedScore"]}]
    }
    baseline["cases"].append(baseline["cases"][0])
    with pytest.raises(ValueError, match="each calibration case once"):
        compare_reports(report, baseline)


def test_comparison_can_use_a_legacy_report_for_the_same_corpus(report):
    baseline = deepcopy(report)
    for case in baseline["cases"]:
        case.pop("caseDigest")

    assert compare_reports(report, baseline) == {"cases": []}

    baseline["corpusDigest"] = "1" * 64
    with pytest.raises(ValueError, match="valid per-case digests"):
        compare_reports(report, baseline)


def test_comparison_across_corpora_excludes_new_removed_and_redefined_cases(report):
    baseline = deepcopy(report)
    baseline["corpusDigest"] = "1" * 64
    cases = {case["id"]: case for case in baseline["cases"]}
    cases["mcp-https"]["outcome"] = "false_positive"
    cases["mcp-http"].update(caseDigest="2" * 64, outcome="false_negative")
    cases.pop("portable-plugin-https-mcp")
    discarded = cases.pop("portable-plugin-http-mcp")
    cases["old-fixture"] = {**discarded, "id": "old-fixture", "caseDigest": "3" * 64}
    baseline["cases"] = list(cases.values())

    assert compare_reports(report, baseline) == {
        "cases": [{"id": "mcp-https", "changedFields": ["outcome"]}],
        "corpusChanges": {
            "comparedCases": len(report["cases"]) - 3,
            "added": ["portable-plugin-http-mcp", "portable-plugin-https-mcp"],
            "removed": ["old-fixture"],
            "redefined": ["mcp-http"],
        },
    }

"""Regression tests for the offline scanner calibration report."""

import json
from copy import deepcopy

import pytest
from codex_plugin_scanner.integrations.cisco_mcp_scanner import CiscoIntegrationStatus, CiscoMcpScanSummary
from codex_plugin_scanner.models import CategoryResult, CheckResult, ScanResult
from codex_plugin_scanner.verification import VerificationResult
from scripts import scanner_calibration
from scripts.scanner_calibration import compare_reports, run_calibration, summarize


@pytest.fixture(scope="module")
def report():
    # Module-scoped setup precedes the function-scoped native-regression env.
    from tests.native_runtime_fixtures import _resolve_native_hook_runtime

    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("HOL_GUARD_NATIVE", "force")
        patch.setenv("HOL_GUARD_NATIVE_BINARY", str(_resolve_native_hook_runtime()))
        return run_calibration()


def test_corpus_reports_labeled_outcomes_without_fixture_contents(report):
    cases = {case["id"]: case for case in report["cases"]}
    assert {case_id: case["outcome"] for case_id, case in cases.items()} == {
        "mcp-https": "true_negative",
        "mcp-http": "true_positive",
        "plugin-docs-only-mcp": "true_negative",
        "plugin-http-mcp": "true_positive",
        "claude-plugin-https-mcp": "true_negative",
        "claude-plugin-http-mcp": "true_positive",
        "gemini-streamable-https-mcp": "true_negative",
        "gemini-streamable-http-mcp": "true_positive",
        "gemini-sse-https-mcp": "true_negative",
        "gemini-sse-http-mcp": "true_positive",
        "portable-plugin-https-mcp": "true_negative",
        "portable-plugin-http-mcp": "true_positive",
        "plugin-read-only-workflow": "true_negative",
        "plugin-write-all-workflow": "true_positive",
        "plugin-pinned-action-unbound": "true_negative",
        "plugin-mutable-action-unbound": "true_positive",
        "skill-with-description": "true_negative",
        "skill-missing-description": "true_positive",
        "read-only-notes": "ambiguous",
        "mcp-missing-identity": "incomplete",
    }
    assert cases["mcp-missing-identity"]["confidence"] == "low"
    assert cases["mcp-http"]["checkStatus"] == "evaluated"
    assert cases["plugin-docs-only-mcp"]["checkStatus"] == "not_applicable"
    assert report["metrics"]["labeledCaseCoverage"] == {
        "evaluated": 18,
        "total": 18,
        "rate": 1.0,
        "expectedNotApplicable": 1,
    }
    assert report["metrics"]["reproducibleCases"] == len(cases)
    assert report["metrics"]["correctnessByConfidence"] == {
        "low": {"correct": 2, "labeled": 2},
        "medium": {"correct": 16, "labeled": 16},
        "high": {"correct": 0, "labeled": 0},
    }
    target_outcomes = [
        (item["rule"], item["surface"], item["outcomes"]) for item in report["metrics"]["byRuleAndSurface"]
    ]
    assert target_outcomes == [
        ("GITHUB_ACTIONS_WRITE_ALL", "codex", {"true_negative": 1, "true_positive": 1}),
        ("GITHUB_ACTION_UNPINNED", "codex", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "agent-plugins", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "claude", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "codex", {"true_negative": 1, "true_positive": 1}),
        ("MCP_REMOTE_URL_INSECURE", "gemini", {"true_negative": 2, "true_positive": 2}),
        ("MCP_REMOTE_URL_INSECURE", "mcp", {"true_negative": 1, "true_positive": 1}),
        ("SKILL_FRONTMATTER_INVALID", "skill", {"true_negative": 1, "true_positive": 1}),
    ]
    serialized = json.dumps(report)
    assert "scanner-fixture.invalid" not in serialized
    assert "/scanner-calibration-" not in serialized
    assert "Summarize user-supplied notes" not in serialized


def test_confidence_comparison_skips_empty_levels_and_counts_both_kinds_of_error():
    def case(confidence, outcome, reproducible=True):
        label = "vulnerable" if outcome in {"true_positive", "false_negative"} else "benign"
        return {"label": label, "outcome": outcome, "confidence": confidence, "reproducible": reproducible}

    cases = [
        case("low", "true_negative"),
        case("low", "true_positive"),
        case("high", "false_negative", False),
        case("high", "false_positive"),
        case("high", "true_negative"),
        case("high", "unavailable"),
    ]
    metrics = summarize(cases)
    assert metrics["errorRateByConfidence"] == {"low": 0, "medium": None, "high": 2 / 3}
    assert metrics["maxConfidenceErrorIncrease"] == 2 / 3
    assert metrics["evaluatedReproducibility"] == {"identical": 4, "evaluated": 5, "rate": 0.8}
    assert summarize(cases[:2])["maxConfidenceErrorIncrease"] is None
    assert summarize(cases[5:])["evaluatedReproducibility"]["rate"] is None
    improving = summarize([case("medium", "false_positive"), case("high", "true_positive")])
    assert improving["maxConfidenceErrorIncrease"] == 0
    mixed = summarize([case("low", "true_positive"), case("medium", "false_negative"), case("high", "true_positive")])
    assert mixed["maxConfidenceErrorIncrease"] == 1


@pytest.mark.parametrize("order", [("unavailable", "true_negative"), ("true_negative", "unavailable")])
def test_one_available_run_counts_as_a_failed_repeat_in_either_order(monkeypatch, order):
    outcomes = iter(order)

    def scan(case, *_args, **_kwargs):
        return {"outcome": next(outcomes) if case["id"] == "mcp-https" else "unavailable", "confidence": "low"}

    monkeypatch.setattr(scanner_calibration, "_scan", scan)
    metrics = run_calibration()["metrics"]
    assert metrics["evaluatedReproducibility"] == {"identical": 0, "evaluated": 1, "rate": 0}
    assert metrics["labeledCaseCoverage"]["evaluated"] == int(order[0] == "true_negative")


def test_metrics_count_misses_and_exclude_unavailable_cases():
    def case(label, outcome):
        return {"label": label, "outcome": outcome, "confidence": "low", "reproducible": True}

    assert summarize([])["falsePositiveRate"] is None
    assert summarize([])["falseNegativeRate"] is None
    assert summarize([])["labeledCaseCoverage"]["rate"] is None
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
    assert metrics["labeledCaseCoverage"] == {
        "evaluated": 3,
        "total": 4,
        "rate": 0.75,
        "expectedNotApplicable": 0,
    }
    assert metrics["correctnessByConfidence"]["low"] == {"correct": 1, "labeled": 3}


def test_local_mcp_calibration_rejects_remote_analyzers(monkeypatch):
    monkeypatch.setenv("MCP_SCANNER_LLM_API_KEY", "fixture")
    with pytest.raises(ValueError, match="without remote analyzer credentials"):
        run_calibration(include_mcp_rules=True)


def test_local_rule_counts_completed_package_scoped_analyzer(monkeypatch, tmp_path):
    case = next(c for c in scanner_calibration._mcp_rule_cases() if c["label"] == "benign")
    scanner_calibration._materialize(case["files"], tmp_path)
    summary = CiscoMcpScanSummary(CiscoIntegrationStatus.ENABLED, "", (), 2, ("yara",), 0, {})
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *a, **kw: summary)
    assert scanner_calibration._scan(case, tmp_path, "a" * 40)["outcome"] == "true_negative"


def test_unavailable_local_mcp_analyzer_cannot_earn_a_true_negative(monkeypatch, tmp_path):
    monkeypatch.setattr(scanner_calibration, "BEHAVIOR_SCAN", scanner_calibration.STATIC_ONLY)
    for case in scanner_calibration._mcp_rule_cases():
        root = tmp_path / case["id"]
        scanner_calibration._materialize(case["files"], root)
        result = scanner_calibration._scan(case, root, "a" * 40)
        assert result["outcome"] == "unavailable"


def test_behavior_cases_require_real_high_confidence_evidence(monkeypatch):
    calls = []

    def unavailable_probe(root, *, behavior):
        calls.append(behavior)
        config = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
        assert set(config["mcpServers"]) == {"fixture"}
        assert config["mcpServers"]["fixture"]["command"] == scanner_calibration.sys.executable
        return VerificationResult(verify_pass=False, cases=(), workspace=str(root))

    monkeypatch.setattr(scanner_calibration, "verify_plugin", unavailable_probe)
    monkeypatch.setattr(scanner_calibration, "BEHAVIOR_SCAN", scanner_calibration.STATIC_ONLY)

    static_report = run_calibration()
    assert calls == []
    report = run_calibration(include_behavior=True)
    assert calls == [True] * 4
    cases = {case["id"]: case for case in report["cases"] if case["id"].startswith("discovery-")}
    assert {key: case["outcome"] for key, case in cases.items()} == {
        "discovery-read-only": "unavailable",
        "discovery-write-all": "unavailable",
    }
    assert report["metrics"]["correctnessByConfidence"]["high"] == {"correct": 0, "labeled": 0}
    assert report["metrics"]["unavailableLabeledCases"] == 2
    comparison = compare_reports(report, static_report)
    assert comparison["corpusChanges"]["added"] == sorted(cases)
    monkeypatch.setattr(scanner_calibration.sys, "executable", "/fixture/other-install/python")
    other_install = run_calibration(include_behavior=True)
    assert compare_reports(other_install, report) == {"cases": []}


@pytest.mark.parametrize(
    ("checks", "allow_not_applicable", "outcome"),
    [
        ((), False, "unavailable"),
        ((CheckResult("Risk check", True, 0, 1, "did not finish", completed=False),), False, "unavailable"),
        ((CheckResult("Risk check", True, 0, 1, "does not apply", applicable=False),), False, "unavailable"),
        ((CheckResult("Risk check", True, 0, 1, "does not apply", applicable=False),), True, "true_negative"),
        ((CheckResult("Risk check", True, 1, 1, "finished"),), False, "true_negative"),
    ],
)
def test_missing_and_skipped_checks_do_not_inflate_benign_accuracy(
    monkeypatch, tmp_path, checks, allow_not_applicable, outcome
):
    result = ScanResult(
        100, "A", (CategoryResult("Fixture", checks),), "2026-01-01T00:00:00Z", str(tmp_path), ecosystems=("mcp",)
    )
    monkeypatch.setattr(scanner_calibration, "scan_plugin", lambda *_args: result)
    case = {
        "label": "benign",
        "surface": "mcp",
        "rule": "FIXTURE_RULE",
        "check": "Risk check",
        "allowNotApplicable": allow_not_applicable,
    }

    assert scanner_calibration._scan(case, tmp_path, "a" * 64)["outcome"] == outcome


def test_completed_checks_are_independent_of_points_earned(report):
    cases = {case["id"]: case for case in report["cases"]}
    secure, insecure = cases["mcp-https"], cases["mcp-http"]
    assert secure["coveragePercent"] > insecure["coveragePercent"]
    assert secure["checkCoveragePercent"] == insecure["checkCoveragePercent"]
    assert secure["coverageFingerprint"] == insecure["coverageFingerprint"]
    assert secure["completedCheckCount"] > 0
    assert secure["applicableCheckCount"] >= secure["completedCheckCount"]


def test_comparison_detects_changes_in_check_scope_even_at_equal_completion(report):
    baseline = deepcopy(report)
    baseline["cases"][0].update(coverageFingerprint="0" * 64, analyzerGapCount=99)
    assert compare_reports(report, baseline) == {
        "cases": [{"id": "mcp-https", "changedFields": ["analyzerGapCount", "coverageFingerprint"]}]
    }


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
        for field in (
            "completedCheckCount",
            "applicableCheckCount",
            "checkCoveragePercent",
            "coverageFingerprint",
            "analyzerGapCount",
        ):
            case.pop(field)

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

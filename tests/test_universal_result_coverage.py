"""Check coverage measures completed work across score changes."""

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from codex_plugin_scanner.checks.security import _resource_budget_failure
from codex_plugin_scanner.checks.security_failures import unreadable_scan_input_failure
from codex_plugin_scanner.models import CategoryResult, CheckResult, IntegrationResult, ScanOptions, ScanResult
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.universal_result import build_universal_result

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
MANIFEST = CheckResult("Review manifest", True, 10, 10, "Check passed")
ADVISORY = CheckResult("Check declared scope", True, 0, 0, "Check completed")
ANALYZER = IntegrationResult("fixture scanner", "completed", "Analyzer completed", metadata={"analyzers": "alpha"})
RESULT = ScanResult(
    score=100,
    grade="A",
    categories=(CategoryResult("manifest", (MANIFEST, ADVISORY)),),
    timestamp="2026-11-30T00:00:00Z",
    plugin_dir="example-plugin",
    integrations=(ANALYZER,),
)


def test_discovery_cannot_substitute_for_missing_static_checks() -> None:
    trace = {
        "evidenceType": "behavior",
        "transport": "stdio",
        "discoveryComplete": True,
        "evidenceHash": "c" * 64,
        "redacted": True,
        "timed_out": False,
        "returncode": 0,
    }
    for checks in ((), (replace(MANIFEST, applicable=False),), (replace(MANIFEST, completed=False),)):
        report = build_universal_result(
            replace(RESULT, categories=(CategoryResult("manifest", checks),)),
            profile="default",
            policy_pass=True,
            verify_pass=True,
            raw_score=100,
            effective_score=100,
            source_revision="a" * 40,
            package_digest="sha256:" + "b" * 64,
            verification={"verify_pass": True, "traces": [trace]},
            now=NOW,
        )
        assert report["decision"]["confidence"] == "medium"
        assert report["decision"]["safetyGate"] == "review"
        assert "check_coverage_incomplete" in report["decision"]["reasonCodes"]
        assert report["decision"]["rawSecurityScore"] == 100
        assert report["decision"]["securityScore"] == 0
        assert report["decision"]["scoreDimensions"]["securityBehavior"]["score"] == 0
        assert report["decision"]["scoreDimensions"]["runtimeBehavior"]["score"] == 100
        assert report["coverage"]["pointsCovered"] == 0
        assert report["dimensionEvidence"]["securityBehavior"]["coverage"] == "missing"


def test_successful_unscored_checks_count_when_earned_points_change() -> None:
    baseline = build_json_payload(RESULT, now=NOW)["universal"]["coverage"]
    failed = replace(MANIFEST, passed=False, points=0)
    result = replace(RESULT, categories=(CategoryResult("manifest", (ADVISORY, failed)),))
    lower = build_json_payload(result, now=NOW)["universal"]["coverage"]

    assert baseline["coveragePercent"] == 100
    assert lower["coveragePercent"] == 0
    assert baseline["checkCoveragePercent"] == lower["checkCoveragePercent"] == 100
    assert baseline["coverageFingerprint"] == lower["coverageFingerprint"]


def test_unfinished_checks_lower_coverage_and_change_the_basis() -> None:
    pending = replace(ADVISORY, passed=False, completed=False)
    result = replace(RESULT, categories=(CategoryResult("manifest", (MANIFEST, pending)),))
    baseline = build_json_payload(RESULT, now=NOW)["universal"]["coverage"]
    universal = build_json_payload(result, now=NOW)["universal"]

    assert universal["coverage"]["completedCheckCount"] == 1
    assert universal["coverage"]["checkCoveragePercent"] == 50
    assert universal["coverage"]["coverageFingerprint"] != baseline["coverageFingerprint"]
    assert "check_coverage_incomplete" in universal["decision"]["reasonCodes"]
    assert universal["decision"]["safetyGate"] == "review"
    assert universal["decision"]["tier"] == "reviewed"

    completed = build_json_payload(RESULT, now=NOW)["universal"]
    assert completed["decision"]["safetyGate"] == "pass"
    assert completed["decision"]["securityScore"] == universal["decision"]["securityScore"]


def test_stopped_security_checks_do_not_count_as_complete() -> None:
    stopped = (
        _resource_budget_failure("Bounded file inspection", max_points=5, reason="the check reached its input limit"),
        unreadable_scan_input_failure("File inspection", max_points=5),
    )
    result = replace(RESULT, categories=(CategoryResult("fixture", (MANIFEST, *stopped)),))
    coverage = build_json_payload(result, now=NOW)["universal"]["coverage"]

    assert coverage["applicableCheckCount"] == 3
    assert coverage["completedCheckCount"] == 1
    assert coverage["checkCoveragePercent"] == 33


def test_either_analyzer_availability_or_successful_analyzer_selection_changes_the_basis() -> None:
    baseline = build_json_payload(RESULT, now=NOW)["universal"]["coverage"]
    extended = replace(ANALYZER, metadata={"analyzers": "beta,alpha"})
    reordered = replace(ANALYZER, metadata={"analyzers": "alpha, beta"})
    unavailable = replace(ANALYZER, status="unavailable")
    before, after, missing = (
        build_json_payload(replace(RESULT, integrations=(integration,)), now=NOW)["universal"]["coverage"]
        for integration in (extended, reordered, unavailable)
    )

    assert before["coverageFingerprint"] == after["coverageFingerprint"]
    assert before["analyzerGapCount"] == baseline["analyzerGapCount"] == 0
    assert before["coverageFingerprint"] != baseline["coverageFingerprint"]
    assert missing["analyzerGapCount"] == 1
    assert missing["coverageFingerprint"] != baseline["coverageFingerprint"]


def test_check_identity_and_profile_change_the_basis() -> None:
    baseline = build_json_payload(RESULT, now=NOW)["universal"]["coverage"]
    different_check = replace(MANIFEST, name="Review plugin metadata")
    result = replace(RESULT, categories=(CategoryResult("manifest", (different_check, ADVISORY)),))
    renamed = build_json_payload(result, now=NOW)["universal"]["coverage"]
    strict = build_json_payload(RESULT, profile="strict-security", now=NOW)["universal"]["coverage"]

    assert renamed["checkCoveragePercent"] == baseline["checkCoveragePercent"]
    assert renamed["coverageFingerprint"] != baseline["coverageFingerprint"]
    assert strict["coverageFingerprint"] != baseline["coverageFingerprint"]


def test_standalone_mcp_coverage_and_analyzer_gap_ids_survive_checkout_rename(tmp_path: Path) -> None:
    options = ScanOptions(cisco_mcp_scan="off")
    coverages = []
    for checkout_name in ("server-a", "server-b"):
        checkout = tmp_path / checkout_name
        checkout.mkdir()
        (checkout / ".mcp.json").write_text('{"mcpServers":{"example":{"command":"example-server"}}}', encoding="utf-8")
        result = scan_plugin(checkout, options)
        assert result.ecosystems == ("mcp",)
        coverages.append(build_json_payload(result, now=NOW)["universal"]["coverage"])

    first, second = coverages
    assert first["analyzerGapCount"] == second["analyzerGapCount"] == 1
    assert first["analyzerGaps"] == second["analyzerGaps"]
    assert first["coverageFingerprint"] == second["coverageFingerprint"]

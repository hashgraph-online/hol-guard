"""Public score decisions on identical static checks under security-score.v4."""

from datetime import datetime, timezone

import pytest

from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    Finding,
    IntegrationResult,
    ScanResult,
    Severity,
    build_severity_counts,
)
from codex_plugin_scanner.universal_result import build_universal_result


@pytest.mark.parametrize(
    ("case", "score", "gate", "tier", "confidence", "reason"),
    [
        ("clean", 82, "pass", "verified", "high", "behavior_evidence_verified"),
        ("high", 69, "review", "reviewed", "high", "score_capped_high_risk"),
        ("critical", 0, "blocked", "blocked", "high", "score_capped_blocked"),
        ("denied", 0, "blocked", "blocked", "high", "policy_failed"),
        ("static", 68, "pass", "reviewed", "medium", "source_identity_asserted"),
        ("anonymous", 55, "pass", "reviewed", "low", "source_identity_missing"),
        ("stale", 82, "review", "reviewed", "medium", "evidence_stale"),
        ("unavailable", 82, "review", "reviewed", "medium", "incomplete_integration"),
        ("skipped", 82, "review", "reviewed", "medium", "analyzer_coverage_incomplete"),
    ],
)
def test_score_v4_decisions(case: str, score: int, gate: str, tier: str, confidence: str, reason: str) -> None:
    findings: tuple[Finding, ...] = ()
    if case in ("high", "critical"):
        findings = (Finding("EXAMPLE", Severity(case), "security", "Example", "Synthetic finding"),)
    integrations: tuple[IntegrationResult, ...] = ()
    if case == "unavailable":
        integrations = (IntegrationResult("scanner", "unavailable", "Unavailable"),)
    elif case == "skipped":
        integrations = (IntegrationResult("scanner", "enabled", "Partial", metadata={"input_coverage": "skipped"}),)
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("Security", (CheckResult("fixture", True, 10, 10, "ok"),)),),
        timestamp="2026-10-01T00:00:00Z" if case == "stale" else "2026-11-29T12:00:00Z",
        plugin_dir="example",
        integrations=integrations,
        findings=findings,
        severity_counts=build_severity_counts(findings),
    )
    trace = {
        "evidenceType": "behavior",
        "transport": "stdio",
        "discoveryComplete": True,
        "evidenceHash": "c" * 64,
        "redacted": True,
        "timed_out": False,
        "returncode": 0,
    }
    decision = build_universal_result(
        result,
        profile="default",
        policy_pass=case != "denied",
        verify_pass=True,
        raw_score=100,
        effective_score=100,
        source_revision=None if case == "anonymous" else "a" * 40,
        package_digest=None if case == "anonymous" else "sha256:" + "b" * 64,
        verification=None if case in ("static", "anonymous") else {"verify_pass": True, "traces": [trace]},
        now=datetime(2026, 11, 30, tzinfo=timezone.utc),
    )["decision"]
    assert decision["scoreVersion"] == "security-score.v4"
    assert decision["weightedScore"] == score
    assert decision["safetyGate"] == gate
    assert decision["tier"] == tier
    assert decision["confidence"] == confidence
    assert reason in decision["reasonCodes"]

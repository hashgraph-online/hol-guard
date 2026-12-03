"""Universal result contract tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    Finding,
    IntegrationResult,
    ScanResult,
    Severity,
    build_severity_counts,
)
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.score_registry import SCORE_DIMENSION_WEIGHTS, SECURITY_SCORE_VERSION
from codex_plugin_scanner.universal_result import build_universal_result
from codex_plugin_scanner.verification import RuntimeTrace, VerificationResult

TEST_NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


def test_universal_result_keeps_identity_and_security_decision_separate() -> None:
    finding = Finding(
        rule_id="SEC-CRITICAL",
        severity=Severity.CRITICAL,
        category="security",
        title="Critical finding",
        description="A dangerous capability needs review.",
    )
    result = ScanResult(
        score=42,
        grade="F",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="/private/worktree/source",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
        packages=(),
    )

    payload = build_json_payload(
        replace(result, integrations=(IntegrationResult("optional", "skipped", "not available"),)),
        profile="strict-security",
        policy_pass=False,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )

    universal = payload["universal"]
    assert universal["schemaVersion"] == "universal-scan-result.v1"
    assert universal["artifact"]["sourceRevision"] == "abc123"
    assert universal["decision"]["securityScore"] == 42
    assert universal["decision"]["weightedScore"] == 0
    assert universal["decision"]["scoreVersion"] == SECURITY_SCORE_VERSION
    assert {
        name: dimension["weight"] for name, dimension in universal["decision"]["scoreDimensions"].items()
    } == SCORE_DIMENSION_WEIGHTS
    assert sum(SCORE_DIMENSION_WEIGHTS.values()) == 100
    assert universal["decision"]["freshness"] == "fresh"
    assert universal["evidence"][0]["expiresAt"] == "2026-12-28T00:00:00Z"
    assert universal["decision"]["safetyGate"] == "blocked"
    assert universal["decision"]["tier"] == "blocked"
    assert universal["decision"]["confidence"] == "medium"
    assert "sourcePath" not in universal["artifact"]
    assert "/private/worktree/source" not in str(universal)


def test_universal_result_marks_missing_identity_as_low_confidence() -> None:
    result = ScanResult(
        score=90,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="/private/worktree/source",
        packages=(),
    )

    universal = build_json_payload(result, now=TEST_NOW)["universal"]
    assert universal["decision"]["confidence"] == "low"
    assert "source_identity_missing" in universal["decision"]["reasonCodes"]
    assert universal["decision"]["tier"] == "reviewed"


def test_universal_result_does_not_penalize_absent_optional_surfaces() -> None:
    result = ScanResult(
        score=96,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
        integrations=(
            IntegrationResult(
                "cisco-mcp-scanner",
                "skipped",
                "No .mcp.json found.",
                metadata={"applicability": "not_applicable"},
            ),
        ),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["safetyGate"] == "pass"
    assert universal["decision"]["confidence"] == "medium"
    assert "incomplete_integration" not in universal["decision"]["reasonCodes"]


def test_universal_gate_uses_unsuppressed_findings() -> None:
    finding = Finding(
        rule_id="SEC-CRITICAL",
        severity=Severity.CRITICAL,
        category="security",
        title="Critical finding",
        description="A dangerous capability needs review.",
    )
    raw_result = ScanResult(
        score=40,
        grade="F",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
    )
    filtered_result = replace(
        raw_result,
        score=100,
        grade="A",
        findings=(),
        severity_counts=build_severity_counts(()),
    )

    universal = build_json_payload(
        filtered_result,
        security_result=raw_result,
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["safetyGate"] == "blocked"
    assert "repository_policy_applied" in universal["decision"]["reasonCodes"]


def test_universal_gate_downgrades_failed_verification() -> None:
    result = ScanResult(
        score=96,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )

    universal = build_json_payload(result, verify_pass=False, now=TEST_NOW)["universal"]
    assert universal["decision"]["safetyGate"] == "review"
    assert universal["decision"]["tier"] == "reviewed"
    assert "verification_failed" in universal["decision"]["reasonCodes"]


def test_universal_high_risk_score_is_capped_at_69() -> None:
    finding = Finding(
        rule_id="SEC-HIGH",
        severity=Severity.HIGH,
        category="security",
        title="High finding",
        description="A high-risk finding needs review.",
    )
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("security", (CheckResult("fixture", True, 100, 100, "passed"),)),),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )["universal"]

    assert universal["decision"]["weightedScore"] == 69
    assert universal["decision"]["safetyGate"] == "review"
    assert "score_capped_high_risk" in universal["decision"]["reasonCodes"]


def test_universal_behavior_receipts_omit_trace_names() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("security", (CheckResult("fixture", True, 100, 100, "passed"),)),),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="/private/worktree",
        traces=(
            RuntimeTrace(
                component="mcp",
                name="stdio:/private/maintainer-host",
                command=(),
                returncode=0,
                stdout="[]",
                stderr="[stderr redacted; 0 bytes; sha256=" + "0" * 64 + "]",
                transport="stdio",
                protocol_version="2025-11-25",
                capabilities=("tools",),
                evidence_hash="1" * 64,
            ),
        ),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        verification=verification,
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["tier"] == "verified"
    assert universal["decision"]["confidence"] == "high"
    behavior = next(entry for entry in universal["evidence"] if entry["type"] == "behavior")
    assert behavior["receipts"][0]["name"] is None
    assert behavior["expiresAt"] == "2026-12-05T00:00:00Z"
    assert "private/maintainer-host" not in json.dumps(universal)


def test_universal_static_result_cannot_claim_verified_without_a_trace() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )
    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        verification=VerificationResult(verify_pass=True, cases=(), workspace="plugin", traces=()),
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["tier"] == "reviewed"
    assert universal["decision"]["confidence"] == "medium"


def test_universal_result_marks_expired_evidence_for_review() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2020-01-01T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )["universal"]

    assert universal["decision"]["freshness"] == "stale"
    assert universal["decision"]["safetyGate"] == "review"
    assert universal["decision"]["tier"] == "reviewed"
    assert universal["decision"]["confidence"] == "medium"
    assert "evidence_stale" in universal["decision"]["reasonCodes"]


def test_static_only_result_uses_static_expiry_without_behavior_evidence() -> None:
    collected_at = (TEST_NOW - timedelta(days=8)).isoformat().replace("+00:00", "Z")
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp=collected_at,
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )["universal"]

    assert universal["decision"]["freshness"] == "fresh"
    assert universal["evidence"][0]["expiresAt"] is not None
    assert len(universal["evidence"]) == 1


def test_invalid_collection_timestamp_keeps_freshness_unknown() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="invalid-timestamp",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        now=TEST_NOW,
    )["universal"]

    assert universal["decision"]["freshness"] == "unknown"
    assert universal["evidence"][0]["expiresAt"] is None


def test_remote_evidence_does_not_claim_runtime_verified() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="plugin",
        traces=(
            RuntimeTrace(
                component="mcp",
                name="remote",
                command=(),
                returncode=200,
                stdout="{}",
                stderr="",
                transport="streamable-http",
                evidence_hash="a" * 64,
                evidence_type="remote",
            ),
        ),
    )

    universal = build_json_payload(
        result,
        source_revision="abc123",
        package_digest="sha256:example",
        verification=verification,
        now=TEST_NOW,
    )["universal"]

    assert universal["decision"]["tier"] == "reviewed"
    assert universal["decision"]["confidence"] == "medium"
    assert any(entry["type"] == "remote" for entry in universal["evidence"])


def test_capability_snapshot_and_drift_are_source_bound() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="plugin",
        traces=(
            RuntimeTrace(
                component="mcp",
                name="stdio",
                command=(),
                returncode=0,
                stdout="{}",
                stderr="",
                transport="stdio",
                capabilities=("tools", "prompts"),
                evidence_hash="a" * 64,
            ),
            RuntimeTrace(
                component="mcp",
                name="timed-out",
                command=(),
                returncode=None,
                stdout="",
                stderr="",
                timed_out=True,
                transport="stdio",
                capabilities=("resources",),
                evidence_hash="b" * 64,
            ),
        ),
    )

    first = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    snapshot = first["capabilitySnapshot"]
    assert snapshot["observed"] == ["capability:prompts", "capability:tools", "transport:stdio"]
    assert first["drift"]["status"] == "observed"
    assert first["drift"]["observedCapabilityDigest"] == snapshot["digest"]

    second = build_json_payload(
        result,
        verification=verification,
        previous_capability_snapshot=snapshot,
        now=TEST_NOW,
    )["universal"]
    assert second["drift"]["status"] == "unchanged"
    assert second["drift"]["changedCapabilities"] == []

    changed = build_json_payload(
        result,
        verification=verification,
        previous_capability_snapshot={"observed": ["capability:tools"]},
        now=TEST_NOW,
    )["universal"]
    assert changed["drift"]["status"] == "changed"
    assert changed["drift"]["changedCapabilities"] == ["added:capability:prompts", "added:transport:stdio"]


def _analyzer_gap_result(*integrations: IntegrationResult) -> ScanResult:
    return ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("Security", (CheckResult("manifest", True, 10, 10, "ok"),)),),
        timestamp="2026-01-01T00:00:00+00:00",
        plugin_dir="/tmp/plugin",
        integrations=integrations,
        scope="plugin",
        packages=(),
    )


def test_universal_result_exposes_analyzer_gaps_without_local_paths() -> None:
    result = build_universal_result(
        _analyzer_gap_result(
            IntegrationResult(
                name="cisco-mcp-scanner",
                status="unavailable",
                message="analyzer is not installed",
                metadata={"analyzers": "protocol,policy"},
            ),
            IntegrationResult(
                name="cisco-skill-scanner",
                status="skipped",
                message="not applicable",
                metadata={"applicability": "not_applicable"},
            ),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=100,
        effective_score=100,
        source_revision="abc123",
        now=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )

    coverage = result["coverage"]
    assert coverage["analyzerGapCount"] == 1
    assert coverage["analyzerGaps"] == [
        {
            "id": "analyzer_unavailable:cisco-mcp-scanner",
            "kind": "analyzer_unavailable",
            "name": "cisco-mcp-scanner",
            "status": "unavailable",
            "analyzers": ["protocol", "policy"],
        }
    ]
    assert "/tmp/plugin" not in str(result)


def test_universal_result_classifies_timeout_and_failure_gaps() -> None:
    result = build_universal_result(
        _analyzer_gap_result(
            IntegrationResult(name="remote", status="timed_out", message="timeout"),
            IntegrationResult(name="local", status="failed", message="failed"),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=80,
        effective_score=80,
        source_revision="abc123",
    )

    gaps = result["coverage"]["analyzerGaps"]
    assert [gap["kind"] for gap in gaps] == ["analyzer_timeout", "analyzer_failed"]

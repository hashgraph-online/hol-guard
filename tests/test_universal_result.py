"""Universal result contract tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner import universal_result
from codex_plugin_scanner.checks.operational_security import DEPENDENCY_LOCKFILE_CHECK, check_dependency_lockfiles
from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    Finding,
    IntegrationResult,
    PackageSummary,
    ScanResult,
    Severity,
    build_severity_counts,
)
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.score_registry import SCORE_DIMENSION_WEIGHTS, SECURITY_SCORE_VERSION
from codex_plugin_scanner.verification import RuntimeTrace, VerificationResult

TEST_NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
REVISION = "a" * 40
PACKAGE_DIGEST = "sha256:" + "b" * 64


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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
        now=TEST_NOW,
    )

    universal = payload["universal"]
    assert universal["schemaVersion"] == "universal-scan-result.v1"
    assert universal["artifact"]["sourceRevision"] == REVISION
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


@pytest.mark.parametrize(
    ("revision", "digest", "with_lockfile", "expected"),
    [
        pytest.param("main", "sha256:example", False, 0, id="unbound-labels"),
        pytest.param(REVISION, None, False, 25, id="revision"),
        pytest.param(None, PACKAGE_DIGEST, False, 25, id="digest"),
        pytest.param(REVISION, PACKAGE_DIGEST, False, 50, id="asserted-identities"),
        pytest.param(REVISION, PACKAGE_DIGEST, True, 75, id="asserted-identities-and-lockfile"),
    ],
)
def test_score_distinguishes_asserted_identity_and_observed_lockfiles(
    tmp_path: Path, revision: str | None, digest: str | None, with_lockfile: bool, expected: int
) -> None:
    (tmp_path / "package.json").write_text('{"name":"sample","dependencies":{}}', encoding="utf-8")
    if with_lockfile:
        (tmp_path / "package-lock.json").write_text('{"name":"sample","lockfileVersion":3}', encoding="utf-8")
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("Operational Security", (check_dependency_lockfiles(tmp_path),)),),
        integrations=(IntegrationResult("optional-analyzer", "enabled", "Finished"),),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir=str(tmp_path),
        severity_counts=build_severity_counts(()),
    )

    decision = build_json_payload(result, source_revision=revision, package_digest=digest, now=TEST_NOW)["universal"][
        "decision"
    ]
    dimensions = decision["scoreDimensions"]
    assert dimensions["sourceDependencyProvenance"]["score"] == expected
    assert ("lockfiles" in dimensions["sourceDependencyProvenance"]["evidence"]) == with_lockfile
    assert dimensions["maintenanceReliability"] == {
        "score": 0,
        "weight": 10,
        "evidence": "no-maintenance-evidence",
    }
    assert decision["safetyGate"] == "pass"


def test_universal_result_includes_declared_capabilities_without_behavior() -> None:
    result = ScanResult(
        score=90,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        declared_capabilities=("tools:search", "network_destinations:example.test/mcp"),
    )

    universal = build_json_payload(result, now=TEST_NOW)["universal"]

    snapshot = universal["capabilitySnapshot"]
    assert snapshot["declared"] == ["network_destinations:example.test/mcp", "tools:search"]
    assert snapshot["observed"] == []
    assert len(snapshot["digest"]) == 64
    assert universal["drift"]["status"] == "observed"


def test_universal_result_exposes_a_public_artifact_graph_for_mixed_surfaces() -> None:
    result = ScanResult(
        score=88,
        grade="B",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="/private/worktree/source",
        packages=(
            PackageSummary(
                ecosystem="mcp",
                package_kind="mcp-server",
                root_path="/private/worktree/source/mcp",
                manifest_path="/private/worktree/source/mcp/server.json",
                name="acme/weather",
                version="1.0.0",
                components=("mcp_servers", "mcp_files"),
                declared_capabilities=("tools:forecast",),
            ),
            PackageSummary(
                ecosystem="skill",
                package_kind="skill",
                root_path="/private/worktree/source/skills/weather",
                manifest_path="/private/worktree/source/skills/weather/SKILL.md",
                name="weather",
                components=("skills",),
            ),
            PackageSummary(
                ecosystem="claude",
                package_kind="plugin",
                root_path="/private/worktree/source/claude",
                manifest_path="/private/worktree/source/claude/plugin.json",
                name="/private/worktree/source/secret-name",
                version="v" * 181,
                components=("commands",),
                declared_capabilities=("skills:/private/worktree/source/skill",),
            ),
        ),
    )

    universal = build_json_payload(result, now=TEST_NOW)["universal"]
    graph = universal["artifactGraph"]

    assert graph["schemaVersion"] == "artifact-graph.v1"
    assert {node["kind"] for node in graph["nodes"]} == {"artifact", "package", "surface", "capability"}
    assert {node.get("ecosystem") for node in graph["nodes"] if node["kind"] == "package"} == {"claude", "mcp", "skill"}
    assert {edge["type"] for edge in graph["edges"]} == {"contains", "exposes", "declares"}
    serialized = json.dumps(universal)
    assert "/private/worktree/source" not in serialized
    assert all(len(str(node.get("name", ""))) <= 180 for node in graph["nodes"])
    assert all(len(str(node.get("version", ""))) <= 180 for node in graph["nodes"])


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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["safetyGate"] == "pass"
    assert universal["decision"]["confidence"] == "medium"
    assert "incomplete_integration" not in universal["decision"]["reasonCodes"]


@pytest.mark.parametrize("missing_analyzer", [False, True])
@pytest.mark.parametrize("score_version", [SECURITY_SCORE_VERSION, "security-score.test-next"])
def test_universal_gate_uses_unsuppressed_findings(
    missing_analyzer: bool, score_version: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if score_version != SECURITY_SCORE_VERSION:
        monkeypatch.setattr(universal_result, "SECURITY_SCORE_VERSION", score_version)
        monkeypatch.setattr(
            universal_result,
            "SCORE_DIMENSION_WEIGHTS",
            {name: 100 if name == "packageProtocolConformance" else 0 for name in SCORE_DIMENSION_WEIGHTS},
        )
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
        categories=(
            CategoryResult(
                name="Best Practices",
                checks=(CheckResult(name="README found", passed=True, points=100, max_points=100, message="Found"),),
            ),
        ),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
        integrations=(IntegrationResult("optional", "unavailable", "Not installed"),) if missing_analyzer else (),
    )
    filtered_result = replace(
        raw_result,
        score=100,
        grade="A",
        findings=(),
        severity_counts=build_severity_counts(()),
    )

    control = build_json_payload(filtered_result, source_revision="fixture-revision", now=TEST_NOW)["universal"]
    assert control["decision"]["weightedScore"] > 0
    assert control["decision"]["safetyGate"] == ("review" if missing_analyzer else "pass")

    universal = build_json_payload(
        filtered_result,
        security_result=raw_result,
        source_revision="fixture-revision",
        now=TEST_NOW,
    )["universal"]
    decision = universal["decision"]
    assert decision["scoreVersion"] == score_version
    assert decision["weightedScore"] == 0
    assert decision["safetyGate"] == decision["tier"] == "blocked"
    assert {"critical_finding", "repository_policy_applied"} <= set(decision["reasonCodes"])
    assert universal["coverage"]["coveragePercent"] == 100
    assert universal["coverage"]["incompleteIntegrationCount"] == int(missing_analyzer)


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
        categories=(
            CategoryResult("Operational Security", (CheckResult(DEPENDENCY_LOCKFILE_CHECK, True, 3, 3, "passed"),)),
        ),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
    )

    universal = build_json_payload(
        result,
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
        verification=verification,
        now=TEST_NOW,
    )["universal"]
    assert universal["decision"]["tier"] == "verified"
    assert universal["decision"]["confidence"] == "high"
    assert universal["decision"]["weightedScore"] < 90
    without_digest = build_json_payload(result, source_revision=REVISION, verification=verification, now=TEST_NOW)[
        "universal"
    ]
    assert without_digest["decision"]["tier"] == "reviewed"
    assert without_digest["decision"]["confidence"] == "medium"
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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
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
        source_revision=REVISION,
        package_digest=PACKAGE_DIGEST,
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

"""Evidence and caps for the universal security score."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.operational_security import DEPENDENCY_LOCKFILE_CHECK, check_dependency_lockfiles
from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    Finding,
    IntegrationResult,
    ScanOptions,
    ScanResult,
    Severity,
    build_severity_counts,
)
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.verification import VerificationResult

TEST_NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
REVISION = "a" * 40
PACKAGE_DIGEST = "sha256:" + "b" * 64


@pytest.mark.parametrize(
    ("lock_root", "lock_plugin", "expected"),
    [
        pytest.param(True, False, 0, id="root-lockfile-cannot-cover-unlocked-plugin"),
        pytest.param(False, True, 25, id="locked-plugin-without-root-manifest"),
    ],
)
def test_repository_provenance_includes_each_plugin_lockfile(
    tmp_path: Path, lock_root: bool, lock_plugin: bool, expected: int
) -> None:
    marketplace = tmp_path / ".agents" / "plugins" / "marketplace.json"
    marketplace.parent.mkdir(parents=True)
    marketplace.write_text(
        json.dumps({"name": "repo", "plugins": [{"name": "demo", "source": {"source": "local", "path": "./demo"}}]}),
        encoding="utf-8",
    )
    plugin = tmp_path / "demo"
    manifest = plugin / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"demo","version":"1.0.0"}', encoding="utf-8")
    (plugin / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    if lock_plugin:
        (plugin / "package-lock.json").write_text('{"name":"demo","lockfileVersion":3}', encoding="utf-8")
    if lock_root:
        (tmp_path / "package.json").write_text('{"name":"repo"}', encoding="utf-8")
        (tmp_path / "package-lock.json").write_text('{"name":"repo","lockfileVersion":3}', encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off", ecosystem="codex"))
    assert result.scope == "repository"
    assert [child.plugin_name for child in result.plugin_results] == ["demo"]
    dimensions = build_json_payload(result)["universal"]["decision"]["scoreDimensions"]
    assert dimensions["sourceDependencyProvenance"]["score"] == expected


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

    report = build_json_payload(result, source_revision=revision, package_digest=digest, now=TEST_NOW)["universal"]
    decision = report["decision"]
    support = report["dimensionEvidence"]
    assert support.keys() == decision["scoreDimensions"].keys()
    missing = dict.fromkeys(("evidenceHash", "collectedAt", "expiresAt"))
    assert support["maintenanceReliability"] == {**missing, "coverage": "missing", "confidence": "unknown"}
    assert support["runtimeBehavior"] == support["maintenanceReliability"]
    provenance = support["sourceDependencyProvenance"]
    if expected:
        assert provenance["coverage"] == "partial"
        assert provenance["confidence"] == "low"
        assert provenance["evidenceHash"] == report["evidence"][0]["evidenceHash"]
    else:
        assert provenance == support["maintenanceReliability"]
    dimensions = decision["scoreDimensions"]
    assert dimensions["sourceDependencyProvenance"]["score"] == expected
    assert ("lockfiles" in dimensions["sourceDependencyProvenance"]["evidence"]) == with_lockfile
    assert dimensions["maintenanceReliability"] == {
        "score": 0,
        "weight": 10,
        "evidence": "no-maintenance-evidence",
    }
    assert decision["safetyGate"] == "pass"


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

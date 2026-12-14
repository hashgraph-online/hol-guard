"""Regression tests for scanner evidence freshness and verification tiers."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    IntegrationResult,
    ScanResult,
    build_severity_counts,
)
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.verification import RuntimeTrace, VerificationResult

TEST_NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("collected_at", "analyzer_gap", "freshness", "reason"),
    [
        pytest.param("2026-11-23T00:00:00.000001Z", False, "fresh", None, id="before-expiry"),
        pytest.param("2026-11-23T00:00:00Z", False, "stale", "evidence_stale", id="at-expiry"),
        pytest.param("2026-11-30T00:00:01Z", False, "unknown", "evidence_freshness_unknown", id="future"),
        pytest.param("invalid", False, "unknown", "evidence_freshness_unknown", id="invalid-time"),
        pytest.param("2026-11-28T00:00:00Z", True, "fresh", "analyzer_coverage_incomplete", id="analyzer-gap"),
    ],
)
def test_verified_evidence_requires_current_complete_scan(
    collected_at: str, analyzer_gap: bool, freshness: str, reason: str | None
) -> None:
    integrations = (
        (IntegrationResult("test-analyzer", "enabled", "Finished", metadata={"analyzer_gaps": "syntax"}),)
        if analyzer_gap
        else ()
    )
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("security", (CheckResult("fixture", True, 100, 100, "passed"),)),),
        timestamp=collected_at,
        plugin_dir="plugin",
        severity_counts=build_severity_counts(()),
        integrations=integrations,
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="plugin",
        traces=(
            RuntimeTrace(
                component="mcp",
                name="test-receipt",
                command=(),
                returncode=0,
                stdout="[]",
                stderr="",
                transport="stdio",
                discovery_complete=True,
                evidence_hash="1" * 64,
            ),
        ),
    )

    payload = build_json_payload(
        result,
        source_revision="a" * 40,
        package_digest="sha256:" + "b" * 64,
        verification=verification,
        now=TEST_NOW,
    )
    universal = payload["universal"]
    decision = universal["decision"]
    assert decision["freshness"] == freshness
    assert decision["tier"] == ("verified" if reason is None else "reviewed")
    assert decision["confidence"] == ("high" if reason is None else "medium")
    assert decision["safetyGate"] == ("review" if freshness == "stale" or analyzer_gap else "pass")
    if reason is not None:
        assert reason in decision["reasonCodes"]
    if freshness == "unknown":
        assert all(entry["expiresAt"] is None for entry in universal["evidence"])

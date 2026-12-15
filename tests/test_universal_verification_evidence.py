"""Behavior receipts and confidence in the universal scanner report."""

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from codex_plugin_scanner.models import CategoryResult, CheckResult, ScanResult
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.verification import RuntimeTrace, VerificationCase, VerificationResult

TEST_NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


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
    assert universal["drift"] == {"status": "unknown", "changedCapabilities": []}


@pytest.mark.parametrize("static_is_baseline", [False, True])
def test_declared_only_scan_cannot_establish_observed_drift(static_is_baseline):
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        declared_capabilities=("tools:fixture-reader",),
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="plugin",
        traces=(
            RuntimeTrace(
                "mcp",
                "stdio",
                (),
                0,
                "{}",
                "",
                transport="stdio",
                evidence_hash="a" * 64,
                capabilities=("tools",),
                discovery_complete=True,
            ),
        ),
    )
    baseline_verification = None if static_is_baseline else verification
    current_verification = verification if static_is_baseline else None
    baseline = build_json_payload(result, verification=baseline_verification, now=TEST_NOW)["universal"]
    current = build_json_payload(
        result,
        verification=current_verification,
        now=TEST_NOW,
        previous_capability_snapshot=baseline["capabilitySnapshot"],
    )["universal"]

    static = baseline if static_is_baseline else current
    assert static["capabilitySnapshot"]["declared"] == ["tools:fixture-reader"]
    assert static["capabilitySnapshot"]["observed"] == []
    assert current["drift"]["status"] == "unknown"
    assert current["drift"]["changedCapabilities"] == []


def test_stdio_failure_without_trace_does_not_publish_a_capability_snapshot():
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        declared_capabilities=("manifest:fixture",),
    )
    failed = VerificationResult(
        verify_pass=False,
        cases=(VerificationCase("mcp", "fixture · stdio protocol:server", False, "Probe returned no receipt"),),
        workspace="plugin",
    )
    universal = build_json_payload(
        result,
        verification=failed,
        now=TEST_NOW,
        previous_capability_snapshot={"observed": ["transport:stdio"], "stdioDiscoveryVerified": True},
    )["universal"]

    assert "capabilitySnapshot" not in universal
    assert universal["drift"] == {"status": "unknown", "changedCapabilities": []}


@pytest.mark.parametrize(
    ("changes", "keep_receipt"),
    [
        ({"redacted": False}, False),
        ({"evidence_hash": "not-a-digest"}, False),
        ({"evidence_type": "unknown"}, False),
        ({"evidence_type": "remote", "transport": "streamable-http", "returncode": 0}, False),
        ({"returncode": 1}, True),
        ({"timed_out": True}, True),
        ({"discovery_complete": False}, True),
        ({"discovery_complete": None}, True),
    ],
)
def test_universal_confidence_requires_successful_redacted_stdio_evidence(changes, keep_receipt):
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("security", (CheckResult("fixture", True, 100, 100, "passed"),)),),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
    )
    valid_trace = RuntimeTrace(
        "mcp",
        "stdio",
        (),
        0,
        "{}",
        "",
        transport="stdio",
        evidence_hash="a" * 64,
        capabilities=("tools",),
        discovery_complete=True,
    )
    verification = VerificationResult(
        verify_pass=True, cases=(), workspace="plugin", traces=(replace(valid_trace, **changes),)
    )

    universal = build_json_payload(result, source_revision="a" * 40, verification=verification, now=TEST_NOW)[
        "universal"
    ]

    assert universal["decision"]["tier"] == "reviewed"
    assert universal["decision"]["confidence"] == "medium"
    assert universal["decision"]["scoreDimensions"]["runtimeBehavior"]["score"] == 0
    assert "behavior_evidence_verified" not in universal["decision"]["reasonCodes"]
    assert "capabilitySnapshot" not in universal
    expected_types = ["static", "behavior"] if keep_receipt else ["static"]
    assert [entry["type"] for entry in universal["evidence"]] == expected_types
    if keep_receipt:
        assert universal["evidence"][1]["verificationPass"] is False
        receipt = universal["evidence"][1]["receipts"][0]
        assert receipt["capabilities"] == []
        assert receipt.get("discoveryComplete") is changes.get("discovery_complete", True)


@pytest.mark.parametrize(
    "changes",
    [
        {"timed_out": True},
        {"returncode": 1},
        {"discovery_complete": False},
        {"redacted": False},
        {"evidence_hash": "invalid"},
        {"evidence_type": "unknown"},
        None,
        {},
    ],
)
def test_every_stdio_target_must_complete_discovery(changes):
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("security", (CheckResult("fixture", True, 100, 100, "passed"),)),),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
        declared_capabilities=("tools:fixture",),
    )
    first = RuntimeTrace(
        "mcp", "stdio", (), 0, "", "", transport="stdio", evidence_hash="a" * 64, discovery_complete=True
    )
    second = replace(first, evidence_hash="b" * 64)
    verification = VerificationResult(
        verify_pass=True,
        workspace="plugin",
        cases=(VerificationCase("mcp", "stdio launch:second", False, "Missing receipt"),) if changes is None else (),
        traces=(first,) if changes is None else (first, replace(second, **changes)),
    )
    universal = build_json_payload(
        result,
        source_revision="a" * 40,
        package_digest="sha256:" + "b" * 64,
        verification=verification,
        now=TEST_NOW,
    )["universal"]

    passed = changes == {}
    decision = universal["decision"]
    assert decision["tier"] == ("verified" if passed else "reviewed")
    assert decision["scoreDimensions"]["runtimeBehavior"]["score"] == (100 if passed else 0)
    assert universal["evidence"][1]["verificationPass"] is passed
    assert ("capabilitySnapshot" in universal) is passed
    if not passed:
        assert decision["safetyGate"] == "review"
        assert "verification_failed" in decision["reasonCodes"]
        assert "behavior_evidence_verified" not in decision["reasonCodes"]
        assert universal["drift"]["status"] == "unknown"

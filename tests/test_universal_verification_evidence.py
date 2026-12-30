"""Behavior receipts and confidence in the universal scanner report."""

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from codex_plugin_scanner.models import CategoryResult, CheckResult, ScanResult, build_severity_counts
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.verification import RuntimeTrace, VerificationCase, VerificationResult
from tests.release_diff_fixture import snapshot as release_snapshot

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
        ({"protocol_version": "private-marker"}, False),
        ({"capabilities": ("tools", "private-marker")}, False),
        ({"capabilities": ({"label": "private-marker"},)}, False),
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

    assert "private-marker" not in repr(universal)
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
        code = changes.get("returncode", 0)
        assert receipt.get("exitCode") == (code if type(code) is int and -127 <= code <= 255 else None)
        assert receipt.get("discoveryComplete") is (None if changes.get("discovery_complete", False) is None else False)


@pytest.mark.parametrize(
    "changes",
    [
        {"timed_out": True},
        {"returncode": 1},
        {"discovery_complete": False},
        {"redacted": False},
        {"evidence_hash": "invalid"},
        {"evidence_type": "unknown"},
        {"capabilities": ("tools", "private-marker")},
        {"protocol_version": "private-marker"},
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
    runtime = universal["dimensionEvidence"]["runtimeBehavior"]
    assert runtime["coverage"] == ("complete" if passed else "partial")
    assert runtime["confidence"] == ("high" if passed else "low")
    for field in ("evidenceHash", "collectedAt", "expiresAt"):
        assert runtime[field] == universal["evidence"][1][field]
    assert runtime["evidenceHash"] != universal["dimensionEvidence"]["securityBehavior"]["evidenceHash"]
    assert ("capabilitySnapshot" in universal) is passed
    if not passed:
        assert decision["safetyGate"] == "review"
        assert "verification_failed" in decision["reasonCodes"]
        assert "behavior_evidence_verified" not in decision["reasonCodes"]
        assert universal["drift"]["status"] == "unknown"


@pytest.mark.parametrize("changes", [{"capabilities": ("private-marker",)}, {"protocol_version": "private-marker"}])
def test_remote_receipt_rejects_private_metadata(changes):
    result = ScanResult(score=90, grade="A", categories=(), timestamp="2026-11-28T00:00:00Z", plugin_dir="plugin")
    trace = RuntimeTrace(
        "mcp", "remote", (), 200, "", "", transport="streamable-http", evidence_type="remote", evidence_hash="a" * 64
    )
    verification = VerificationResult(
        verify_pass=True, cases=(), workspace="plugin", traces=(trace, replace(trace, **changes))
    )
    report = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    assert "private-marker" not in repr(report)
    remote = next(entry for entry in report["evidence"] if entry["type"] == "remote")
    assert len(remote["receipts"]) == 1


def test_failed_verification_preserves_completed_discovery_without_runtime_credit():
    result = ScanResult(score=90, grade="A", categories=(), timestamp="2026-11-28T00:00:00Z", plugin_dir="plugin")
    trace = RuntimeTrace(
        "mcp", "stdio", (), 0, "", "", transport="stdio", evidence_hash="a" * 64, discovery_complete=True
    )
    verification = VerificationResult(
        verify_pass=False,
        cases=(VerificationCase("plugin", "manifest", False, "Invalid"),),
        workspace="plugin",
        traces=(trace,),
    )
    report = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    assert report["dimensionEvidence"]["runtimeBehavior"]["coverage"] == "complete"
    assert report["evidence"][1]["verificationPass"] is False
    assert report["decision"]["scoreDimensions"]["runtimeBehavior"]["score"] == 0
    assert report["dimensionEvidence"]["sourceDependencyProvenance"]["coverage"] == "missing"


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
                discovery_complete=True,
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

    partial = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    assert "capabilitySnapshot" not in partial
    assert partial["evidence"][1]["receipts"][1]["capabilities"] == []
    assert partial["drift"]["status"] == "unknown"

    verification = replace(verification, traces=verification.traces[:1])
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
    assert snapshot["stdioDiscoveryVerified"] is True

    legacy_snapshot = {key: value for key, value in snapshot.items() if key != "stdioDiscoveryVerified"}
    legacy_baseline = build_json_payload(
        result,
        verification=verification,
        previous_capability_snapshot=legacy_snapshot,
        now=TEST_NOW,
    )["universal"]
    assert legacy_baseline["drift"] == {"status": "unknown", "changedCapabilities": []}

    changed = build_json_payload(
        result,
        verification=verification,
        previous_capability_snapshot=release_snapshot(["capability:tools"]),
        now=TEST_NOW,
    )["universal"]
    assert changed["drift"]["status"] == "changed"
    assert changed["drift"]["changedCapabilities"] == ["added:capability:prompts", "added:transport:stdio"]


@pytest.mark.parametrize("version", ["2025-11-25", "2025-03-26", "2025-06-18", "2026-07-28"])
def test_universal_history_uses_current_task_coverage_without_changing_snapshot(version):
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
    )
    trace = RuntimeTrace(
        "mcp", "stdio", (), 0, "{}", "",
        transport="stdio",
        protocol_version="2025-11-25",
        evidence_hash="a" * 64,
        capabilities=("tools", "tasks"),
        discovery_complete=True,
    )
    verification = VerificationResult(verify_pass=True, cases=(), workspace="plugin", traces=(trace,))
    previous = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    current_verification = replace(
        verification,
        traces=(replace(trace, protocol_version=version, capabilities=("tools",)),),
    )
    without_baseline = build_json_payload(result, verification=current_verification, now=TEST_NOW)["universal"]
    current = build_json_payload(
        result,
        verification=current_verification,
        now=TEST_NOW,
        previous_capability_snapshot=previous["capabilitySnapshot"],
    )["universal"]
    assert current["capabilitySnapshot"] == without_baseline["capabilitySnapshot"]
    assert current["evidence"] == without_baseline["evidence"]
    assert current["drift"]["status"] == ("changed" if version == "2025-11-25" else "unknown")
    assert current["drift"]["changedCapabilities"] == (
        ["removed:capability:tasks"] if version == "2025-11-25" else []
    )
    inverse = build_json_payload(
        result,
        verification=verification,
        now=TEST_NOW,
        previous_capability_snapshot=current["capabilitySnapshot"],
    )["universal"]
    assert inverse["drift"]["status"] == "unknown"
    assert inverse["drift"]["changedCapabilities"] == []


@pytest.mark.parametrize("mixed", ["older", "remote", "failed"])
def test_universal_history_requires_complete_task_coverage_across_receipts(mixed):
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-11-28T00:00:00Z",
        plugin_dir="plugin",
    )
    trace = RuntimeTrace(
        "mcp", "stdio", (), 0, "{}", "",
        transport="stdio",
        protocol_version="2025-11-25",
        evidence_hash="a" * 64,
        capabilities=("tools", "tasks"),
        discovery_complete=True,
    )
    verification = VerificationResult(verify_pass=True, cases=(), workspace="plugin", traces=(trace,))
    previous = build_json_payload(result, verification=verification, now=TEST_NOW)["universal"]
    absent = replace(trace, capabilities=("tools",))
    if mixed == "older":
        second = replace(absent, protocol_version="2025-03-26")
    elif mixed == "remote":
        second = replace(absent, transport="streamable-http", evidence_type="remote", returncode=200)
    else:
        second = replace(absent, returncode=1, discovery_complete=False)
    current = build_json_payload(
        result,
        verification=replace(verification, traces=(absent, second)),
        previous_capability_snapshot=previous["capabilitySnapshot"],
        now=TEST_NOW,
    )["universal"]
    assert current["drift"]["status"] == "unknown"
    assert "removed:capability:tasks" not in current["drift"]["changedCapabilities"]
    if mixed == "remote":
        assert current["drift"]["changedCapabilities"] == ["added:transport:streamable-http"]
    if mixed == "failed":
        assert "capabilitySnapshot" not in current

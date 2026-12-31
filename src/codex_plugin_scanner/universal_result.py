"""Universal, source-bound result metadata shared by scanner consumers."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NamedTuple, get_args

from .artifact_graph import project_artifact_graph
from .capabilities import observed_capability_drift, public_observation
from .capability_snapshot import json_hash as _json_hash
from .checks.operational_security import DEPENDENCY_LOCKFILE_CHECK
from .dependency_declarations import dependency_source_counts
from .evidence_lifetime import evidence_expiry, evidence_freshness, parse_timestamp, resolve_evidence_max_age_hours
from .models import ScanResult
from .scanner_analyzer_availability import analyzer_availability
from .score_registry import RELEASE_SCORE_VERSION, ReleaseFacts, ScoreCoverage, evaluate_security_score
from .task_coverage import task_absence_measured
from .verification_case import AuthorizationMetadata
from .verification_evidence import failed_stdio_case, redacted_verification_traces, successful_stdio_trace
from .version import __version__

UNIVERSAL_RESULT_SCHEMA_VERSION = "universal-scan-result.v1"


def _coverage(result: ScanResult, profile: str) -> ScoreCoverage:
    checks = [check for category in result.categories for check in category.checks if check.applicable]
    completed_checks = sum(check.completed for check in checks)
    total_points = sum(check.max_points for check in checks)
    covered_points = sum(min(check.max_points, max(0, check.points)) for check in checks if check.completed)
    incomplete_count, analyzer_gaps, analyzer_basis = analyzer_availability(result)
    comparison_basis = {
        "version": "coverage-basis.v1",
        "profile": profile,
        "checks": sorted(
            (category.name, check.name, check.max_points, check.completed)
            for category in result.categories
            for check in category.checks
            if check.applicable
        ),
        "integrations": sorted(analyzer_basis),
        "analyzerGaps": sorted(str(gap["id"]) for gap in analyzer_gaps),
    }
    return {
        "applicableCheckCount": len(checks),
        "completedCheckCount": completed_checks,
        "integrationCount": len(result.integrations),
        "incompleteIntegrationCount": incomplete_count,
        "pointsCovered": covered_points,
        "pointsAvailable": total_points,
        "coveragePercent": round(100 * covered_points / total_points) if total_points else 0,
        "checkCoveragePercent": round(100 * completed_checks / len(checks)) if checks else 0,
        "coverageFingerprint": _json_hash(comparison_basis),
        "analyzerGapCount": len(analyzer_gaps),
        "analyzerGaps": analyzer_gaps,
    }


def _capability_snapshot(
    traces: list[Mapping[str, object]],
    declared: list[str],
    *,
    stdio_discovery_verified: bool = False,
) -> dict[str, object] | None:
    """Normalize declared and observed capability labels before hashing them."""
    observed: set[str] = set()
    for trace in traces:
        transport = trace.get("transport")
        if trace.get("timed_out") is True or (transport == "stdio" and not successful_stdio_trace(trace)):
            continue
        observed.add(f"transport:{transport}")
        capabilities = trace.get("capabilities")
        if isinstance(capabilities, list):
            observed.update(f"capability:{item}" for item in capabilities if isinstance(item, str) and item)
    if not all(map(public_observation, observed)) or (not observed and not declared):
        return None
    body = {"declared": declared, "observed": sorted(observed)}
    return {
        **body,
        "digest": _json_hash(body),
        **({"stdioDiscoveryVerified": True} if stdio_discovery_verified else {}),
    }


class ScanDecisionMetadata(NamedTuple):
    coverage: ScoreCoverage
    decision: dict[str, object]
    traces: list[Mapping[str, object]]
    runtime_verified: bool
    behavior_incomplete: bool
    discovery_complete: bool
    static_expires_at: str | None
    behavior_expires_at: str | None
    remote_expires_at: str | None


def build_scan_decision_metadata(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    verify_pass: bool,
    raw_score: int,
    effective_score: int,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    package_digest: str | None = None,
    verification: Mapping[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
    release: ReleaseFacts | None = None,
) -> ScanDecisionMetadata:
    """Compute coverage and decision metadata without projecting an artifact graph."""
    decision_result = security_result or result
    coverage = _coverage(decision_result, profile)
    traces = redacted_verification_traces(verification)
    # Count attempts before filtering. A rejected receipt must not disappear
    # from the set of targets required for successful discovery.
    raw_traces = verification.get("traces") if verification is not None else None
    attempted = (
        sum(isinstance(trace, Mapping) and trace.get("transport") == "stdio" for trace in raw_traces)
        if isinstance(raw_traces, list)
        else 0
    )
    stdio = [trace for trace in traces if trace.get("transport") == "stdio"]
    failed_case = failed_stdio_case(verification)
    discovery_complete = (
        not failed_case
        and attempted > 0
        and len(stdio) == attempted
        and all(successful_stdio_trace(trace) for trace in stdio)
    )
    runtime_verified = (
        discovery_complete and verify_pass and verification is not None and verification.get("verify_pass") is True
    )
    behavior_incomplete = failed_case or (attempted > 0 and not runtime_verified)
    now = now or datetime.now(timezone.utc)
    collected_at = parse_timestamp(result.timestamp)
    if collected_at is not None and collected_at > now:
        collected_at = None
    age_limits = resolve_evidence_max_age_hours(evidence_max_age_hours)
    static_expires_at = evidence_expiry(collected_at, age_limits["static"])
    static_freshness = evidence_freshness(static_expires_at, now=now)
    remote_evidence = any(trace.get("transport") == "streamable-http" for trace in traces)
    behavior_expires_at = evidence_expiry(collected_at, age_limits["behavior"]) if stdio else None
    remote_expires_at = evidence_expiry(collected_at, age_limits["remote"]) if remote_evidence else None
    receipt_states = [static_freshness]
    if stdio:
        receipt_states.append(evidence_freshness(behavior_expires_at, now=now))
    if remote_evidence:
        receipt_states.append(evidence_freshness(remote_expires_at, now=now))
    freshness = "stale" if "stale" in receipt_states else "unknown" if "unknown" in receipt_states else "fresh"
    score_decision = evaluate_security_score(
        result,
        security_result=security_result,
        coverage=coverage,
        source_revision=source_revision,
        package_digest=package_digest,
        raw_score=raw_score,
        effective_score=effective_score,
        policy_pass=policy_pass,
        verify_pass=verify_pass and not behavior_incomplete,
        runtime_verified=runtime_verified,
        freshness=freshness,
        release=release,
    )
    return ScanDecisionMetadata(
        coverage,
        score_decision,
        traces,
        runtime_verified,
        behavior_incomplete,
        discovery_complete,
        static_expires_at,
        behavior_expires_at,
        remote_expires_at,
    )


def _checked_dependencies(result: ScanResult) -> bool:
    pending = [result]
    while pending:
        scan = pending.pop()
        pending.extend(scan.plugin_results)
        if any(
            check.name == DEPENDENCY_LOCKFILE_CHECK and check.applicable and check.completed
            for category in scan.categories
            for check in category.checks
        ):
            return True
    return False


def _dimension_evidence(
    entries: list[dict[str, Any]],
    coverage: ScoreCoverage,
    decision: Mapping[str, Any],
    result: ScanResult,
    discovery_complete: bool,
) -> dict[str, dict[str, object]]:
    """Index the receipts supporting each v4 input without changing the score calculation."""
    static = entries[0]
    behavior = next((entry for entry in entries if entry["type"] == "behavior"), None)
    dimensions = decision["scoreDimensions"]

    def support(entry: Mapping[str, Any] | None, complete: bool = False) -> dict[str, object]:
        if entry is None:
            return {
                "coverage": "missing",
                "confidence": "unknown",
                "evidenceHash": None,
                "collectedAt": None,
                "expiresAt": None,
            }
        confident = complete and decision["freshness"] == "fresh"
        return {
            "coverage": "complete" if complete else "partial",
            "confidence": decision["confidence"] if confident else "low",
            "evidenceHash": entry["evidenceHash"],
            "collectedAt": entry["collectedAt"],
            "expiresAt": entry["expiresAt"],
        }

    checked = static if coverage["completedCheckCount"] else None
    complete = (
        coverage["completedCheckCount"] == coverage["applicableCheckCount"]
        and not coverage["analyzerGapCount"]
        and not coverage["incompleteIntegrationCount"]
    )
    return {
        "securityBehavior": support(checked, complete),
        "packageProtocolConformance": support(checked if coverage["pointsAvailable"] else None, complete),
        # v4 has assertions and dependency controls but no independent release proof.
        "sourceDependencyProvenance": support(
            static if dimensions["sourceDependencyProvenance"]["score"] or _checked_dependencies(result) else None
        ),
        "runtimeBehavior": support(behavior, discovery_complete),
        "maintenanceReliability": support(static if decision["scoreVersion"] == RELEASE_SCORE_VERSION else None),
        "transparency": support(static, dimensions["transparency"]["score"] == 100),
    }


def build_universal_result(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    verify_pass: bool,
    raw_score: int,
    effective_score: int,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: Mapping[str, object] | None = None,
    previous_capability_snapshot: Mapping[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Build the consumer-facing metadata without exposing local paths or source content."""

    decision_result = security_result or result
    (
        coverage,
        score_decision,
        traces,
        runtime_verified,
        behavior_incomplete,
        discovery_complete,
        static_expires_at,
        behavior_expires_at,
        remote_expires_at,
    ) = build_scan_decision_metadata(
        result,
        profile=profile,
        policy_pass=policy_pass,
        verify_pass=verify_pass,
        raw_score=raw_score,
        effective_score=effective_score,
        security_result=security_result,
        source_revision=source_revision,
        package_digest=package_digest,
        verification=verification,
        now=now,
        evidence_max_age_hours=evidence_max_age_hours,
    )
    artifact_graph, public_declared = project_artifact_graph(result, include_snapshot=not behavior_incomplete)
    capability_snapshot = (
        None
        if behavior_incomplete
        else _capability_snapshot(
            traces,
            public_declared,
            stdio_discovery_verified=runtime_verified,
        )
    )
    # Hash the detected set independently of display order. An empty scan
    # cannot establish which surfaces were present.
    surface_binding = (
        {"surfaceDigest": _json_hash(["scanner-surfaces.v1", sorted(set(result.ecosystems))])}
        if result.ecosystems
        else {}
    )
    identity = {
        "artifactKind": "repository" if result.scope == "repository" else "plugin",
        "sourceRevision": source_revision,
        "releaseVersion": release_version,
        "packageDigest": package_digest,
        "surfaces": list(result.ecosystems),
        **surface_binding,
    }
    edges = artifact_graph["edges"]
    declared = sum(edge["type"] == "declaresDependency" for edge in edges) if isinstance(edges, list) else 0
    source_counts = dependency_source_counts(result)
    evidence_core = {
        "type": "static",
        **(
            {"dependencySources": source_counts}
            if not artifact_graph["truncated"] and source_counts and declared == sum(source_counts.values())
            else {}
        ),
        **surface_binding,
        "producer": "plugin-scanner",
        "scannerVersion": __version__,
        "rulesetVersion": score_decision["scoreVersion"],
        "sourceRevision": source_revision,
        "packageDigest": package_digest,
        "collectedAt": result.timestamp,
        "expiresAt": static_expires_at,
        "redactionState": "redacted",
        "coverage": coverage,
    }
    evidence_hash = _json_hash(
        {
            "identity": identity,
            "evidence": evidence_core,
            "findings": [finding.rule_id for finding in decision_result.findings],
        }
    )
    evidence = {**evidence_core, "evidenceHash": evidence_hash}
    evidence_entries: list[dict[str, Any]] = [evidence]
    if traces:
        behavior_receipts: list[dict[str, object]] = []
        remote_receipts: list[dict[str, object]] = []
        for trace in traces:
            capabilities = trace.get("capabilities")
            if trace.get("transport") == "stdio" and not successful_stdio_trace(trace):
                capabilities = []
            receipt = {
                "name": None,
                "transport": trace.get("transport"),
                "protocolVersion": trace.get("protocolVersion"),
                "capabilities": capabilities if isinstance(capabilities, list) else [],
                "evidenceHash": trace.get("evidenceHash"),
                "redacted": trace.get("redacted") is True,
                "timedOut": trace.get("timed_out") is True,
            }
            if trace.get("evidenceType", "behavior") == "remote":
                status = trace.get("returncode")
                if type(status) is int:
                    receipt["statusCode"] = status
                rate_limit = trace.get("rateLimit")
                stage = rate_limit.get("stage") if isinstance(rate_limit, Mapping) else None
                if (
                    isinstance(rate_limit, Mapping)
                    and type(status) is int
                    and (
                        (status == 429 and stage == "endpoint")
                        or (status in (401, 403) and stage in ("resource-metadata", "issuer-metadata"))
                    )
                ):
                    delay = rate_limit.get("retryAfterSeconds")
                    receipt["rateLimit"] = {
                        "stage": stage,
                        **({"retryAfterSeconds": delay} if type(delay) is int and 0 <= delay < 2**53 else {}),
                    }
                metadata = trace.get("authorizationMetadata")
                if (
                    status in (401, 403)
                    and trace.get("timed_out") is False
                    and rate_limit is None
                    and isinstance(metadata, str)
                    and metadata in get_args(AuthorizationMetadata)
                ):
                    receipt["authorizationMetadata"] = metadata
                remote_receipts.append(receipt)
            else:
                trace_complete = trace.get("discoveryComplete")
                code = trace.get("returncode")
                if type(code) is int and -127 <= code <= 255:
                    receipt["exitCode"] = code
                for key, limit in (("capturedStdoutBytes", 256 * 1024), ("capturedStderrBytes", 8 * 1024 * 1024)):
                    size = trace.get(key)
                    if type(size) is int and 0 <= size <= limit:
                        receipt[key] = size
                if type(trace_complete) is bool:
                    receipt["discoveryComplete"] = successful_stdio_trace(trace)
                inventory = trace.get("toolInventorySha256")
                if (
                    successful_stdio_trace(trace)
                    and isinstance(inventory, str)
                    and re.fullmatch("[a-f0-9]{64}", inventory)
                ):
                    receipt["toolInventorySha256"] = inventory
                behavior_receipts.append(receipt)
        if behavior_receipts:
            behavior_core = {
                "type": "behavior",
                **surface_binding,
                "producer": "plugin-scanner",
                "scannerVersion": __version__,
                "rulesetVersion": score_decision["scoreVersion"],
                "sourceRevision": source_revision,
                "packageDigest": package_digest,
                "collectedAt": result.timestamp,
                "expiresAt": behavior_expires_at,
                "redactionState": "redacted",
                "coverage": coverage,
                "verificationPass": runtime_verified,
                "receipts": behavior_receipts,
            }
            behavior_hash = _json_hash(behavior_core)
            evidence_entries.append({**behavior_core, "evidenceHash": behavior_hash})
        if remote_receipts:
            remote_core = {
                "type": "remote",
                **surface_binding,
                "producer": "plugin-scanner",
                "scannerVersion": __version__,
                "rulesetVersion": score_decision["scoreVersion"],
                "sourceRevision": source_revision,
                "packageDigest": package_digest,
                "collectedAt": result.timestamp,
                "expiresAt": remote_expires_at,
                "redactionState": "redacted",
                "coverage": coverage,
                "receipts": remote_receipts,
            }
            remote_hash = _json_hash(remote_core)
            evidence_entries.append({**remote_core, "evidenceHash": remote_hash})

    payload: dict[str, Any] = {
        "schemaVersion": UNIVERSAL_RESULT_SCHEMA_VERSION,
        "artifact": identity,
        "evidence": evidence_entries,
        "dimensionEvidence": _dimension_evidence(
            evidence_entries, coverage, score_decision, result, discovery_complete
        ),
        "decision": {
            "eligibility": "eligible" if result.packages or result.scope == "repository" else "unassessed",
            **score_decision,
            "profile": profile,
        },
        "drift": observed_capability_drift(
            capability_snapshot,
            previous_capability_snapshot,
            current_task_absence=lambda: task_absence_measured(capability_snapshot, evidence_entries, identity),
        ),
        "coverage": coverage,
        "artifactGraph": artifact_graph,
    }
    if capability_snapshot is not None:
        payload["capabilitySnapshot"] = capability_snapshot
    payload["resultHash"] = _json_hash(payload)
    return payload

"""Universal, source-bound result metadata shared by scanner consumers."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NamedTuple

from .artifact_graph import project_artifact_graph
from .capabilities import observed_capability_drift, public_observation
from .evidence_lifetime import evidence_expiry, evidence_freshness, parse_timestamp, resolve_evidence_max_age_hours
from .models import IntegrationResult, ScanResult
from .score_registry import ScoreCoverage, evaluate_security_score
from .verification_evidence import failed_stdio_case, redacted_verification_traces, successful_stdio_trace
from .version import __version__

UNIVERSAL_RESULT_SCHEMA_VERSION = "universal-scan-result.v1"


def _json_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _incomplete_integrations(result: ScanResult) -> list[str]:
    complete_statuses = {"enabled", "completed", "passed", "ok"}
    return [
        integration.name
        for integration in result.integrations
        if integration.status.strip().lower() not in complete_statuses
        and integration.metadata.get("applicability") != "not_applicable"
    ]


def _integration_analyzers(integration: IntegrationResult) -> tuple[str, ...]:
    return tuple(name.strip() for name in integration.metadata.get("analyzers", "").split(",") if name.strip())


def _analyzer_gaps(result: ScanResult) -> list[dict[str, object]]:
    """Expose unavailable analyzer coverage without treating it as a pass."""

    complete_statuses = {"enabled", "completed", "passed", "ok"}
    gaps: list[dict[str, object]] = []
    for integration in result.integrations:
        status = integration.status.strip().lower()
        failed_analyzers = tuple(
            item.strip() for item in integration.metadata.get("analyzer_gaps", "").split(",") if item.strip()
        )
        not_applicable = integration.metadata.get("applicability") == "not_applicable"
        if not_applicable:
            continue
        input_coverage = integration.metadata.get("input_coverage")
        if status in complete_statuses and input_coverage in {"skipped", "incomplete"}:
            kind = "analyzer_skipped" if input_coverage == "skipped" else "analyzer_incomplete"
            gaps.append(
                {"id": f"{kind}:{integration.name}", "kind": kind, "name": integration.name, "status": "partial"}
            )
        if status in complete_statuses and not failed_analyzers:
            continue
        kind = {
            "unavailable": "analyzer_unavailable",
            "timed_out": "analyzer_timeout",
            "timeout": "analyzer_timeout",
            "failed": "analyzer_failed",
            "error": "analyzer_failed",
            "skipped": "analyzer_skipped",
        }.get(status, "analyzer_incomplete")
        analyzers = _integration_analyzers(integration)
        if failed_analyzers:
            for analyzer in failed_analyzers:
                gaps.append(
                    {
                        "id": f"analyzer_failed:{integration.name}:{analyzer}",
                        "kind": "analyzer_failed",
                        "name": integration.name,
                        "status": "partial" if status in complete_statuses else status or "unknown",
                        "analyzer": analyzer,
                    }
                )
            continue
        gap: dict[str, object] = {
            "id": f"{kind}:{integration.name}",
            "kind": kind,
            "name": integration.name,
            "status": status or "unknown",
        }
        if analyzers:
            gap["analyzers"] = list(analyzers)
        gaps.append(gap)
    return gaps


def _coverage(result: ScanResult, incomplete_integrations: list[str], profile: str) -> ScoreCoverage:
    checks = [check for category in result.categories for check in category.checks if check.applicable]
    completed_checks = sum(check.completed for check in checks)
    total_points = sum(check.max_points for check in checks)
    covered_points = sum(min(check.max_points, max(0, check.points)) for check in checks)
    analyzer_gaps = _analyzer_gaps(result)
    comparison_basis = {
        "version": "coverage-basis.v1",
        "profile": profile,
        "checks": sorted(
            (category.name, check.name, check.max_points, check.completed)
            for category in result.categories
            for check in category.checks
            if check.applicable
        ),
        "integrations": sorted(
            (integration.name, sorted(set(_integration_analyzers(integration))))
            for integration in result.integrations
            if integration.metadata.get("applicability") != "not_applicable"
        ),
        "analyzerGaps": sorted(str(gap["id"]) for gap in analyzer_gaps),
    }
    return {
        "applicableCheckCount": len(checks),
        "completedCheckCount": completed_checks,
        "integrationCount": len(result.integrations),
        "incompleteIntegrationCount": len(incomplete_integrations),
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
) -> ScanDecisionMetadata:
    """Compute coverage and decision metadata without projecting an artifact graph."""
    decision_result = security_result or result
    incomplete_integrations = _incomplete_integrations(decision_result)
    coverage = _coverage(decision_result, incomplete_integrations, profile)
    traces = redacted_verification_traces(verification)
    has_behavior_receipts = any(trace.get("transport") == "stdio" for trace in traces)
    runtime_verified = (
        verify_pass
        and verification is not None
        and verification.get("verify_pass") is True
        and any(successful_stdio_trace(trace) for trace in traces)
    )
    now = now or datetime.now(timezone.utc)
    collected_at = parse_timestamp(result.timestamp)
    if collected_at is not None and collected_at > now:
        collected_at = None
    age_limits = resolve_evidence_max_age_hours(evidence_max_age_hours)
    static_expires_at = evidence_expiry(collected_at, age_limits["static"])
    static_freshness = evidence_freshness(static_expires_at, now=now)
    remote_evidence = any(trace.get("transport") == "streamable-http" for trace in traces)
    behavior_expires_at = evidence_expiry(collected_at, age_limits["behavior"]) if has_behavior_receipts else None
    remote_expires_at = evidence_expiry(collected_at, age_limits["remote"]) if remote_evidence else None
    receipt_states = [static_freshness]
    if has_behavior_receipts:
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
        verify_pass=verify_pass,
        runtime_verified=runtime_verified,
        freshness=freshness,
    )
    return ScanDecisionMetadata(
        coverage,
        score_decision,
        traces,
        runtime_verified,
        static_expires_at,
        behavior_expires_at,
        remote_expires_at,
    )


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
    coverage, score_decision, traces, runtime_verified, static_expires_at, behavior_expires_at, remote_expires_at = (
        build_scan_decision_metadata(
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
    )
    behavior_incomplete = (
        any(trace.get("transport") == "stdio" for trace in traces) and not runtime_verified
    ) or failed_stdio_case(verification)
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
    evidence_core = {
        "type": "static",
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
                remote_receipts.append(receipt)
            else:
                discovery_complete = trace.get("discoveryComplete")
                if type(discovery_complete) is bool:
                    receipt["discoveryComplete"] = discovery_complete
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
        "decision": {
            "eligibility": "eligible" if result.packages or result.scope == "repository" else "unassessed",
            **score_decision,
            "profile": profile,
        },
        "drift": observed_capability_drift(capability_snapshot, previous_capability_snapshot),
        "coverage": coverage,
        "artifactGraph": artifact_graph,
    }
    if capability_snapshot is not None:
        payload["capabilitySnapshot"] = capability_snapshot
    payload["resultHash"] = _json_hash(payload)
    return payload

"""Universal, source-bound result metadata shared by scanner consumers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

from .artifact_graph import build_artifact_graph
from .models import IntegrationResult, ScanResult, Severity
from .score_registry import (
    PACKAGE_DIGEST_ASSERTED,
    SCORE_DIMENSION_WEIGHTS,
    SECURITY_SCORE_VERSION,
    SOURCE_REVISION_ASSERTED,
    collect_provenance_signals,
)
from .verification_evidence import failed_stdio_case, redacted_verification_traces, successful_stdio_trace
from .version import __version__

UNIVERSAL_RESULT_SCHEMA_VERSION = "universal-scan-result.v1"
EVIDENCE_TTL_DAYS = {"static": 30, "behavior": 7, "remote": 1}


def resolve_evidence_max_age_hours(overrides: Mapping[str, int] | None = None) -> dict[str, int]:
    limits = {kind: days * 24 for kind, days in EVIDENCE_TTL_DAYS.items()}
    for kind, hours in (overrides or {}).items():
        ceiling = limits.get(kind)
        if ceiling is None:
            raise ValueError("Evidence kind must be static, behavior, or remote.")
        if type(hours) is not int or not 1 <= hours <= ceiling:
            raise ValueError(f"Evidence age for {kind} must be a whole number between 1 and {ceiling} hours.")
        limits[kind] = hours
    return limits


def _json_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_timestamp(value: str) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=timezone.utc)


def _evidence_expiry(collected_at: datetime | None, max_age_hours: int) -> str | None:
    if collected_at is None:
        return None
    expiry = collected_at + timedelta(hours=max_age_hours)
    return expiry.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _evidence_freshness(expires_at: str | None, *, now: datetime) -> str:
    if expires_at is None:
        return "unknown"
    expiry = _parse_timestamp(expires_at)
    if expiry is None:
        return "unknown"
    return "fresh" if expiry > now else "stale"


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


def _coverage(result: ScanResult, incomplete_integrations: list[str], profile: str) -> dict[str, Any]:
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


def _score_dimensions(
    *,
    effective_score: int,
    coverage: dict[str, int],
    has_identity: bool,
    provenance_signals: tuple[str, ...],
    runtime_verified: bool,
    critical_findings: int,
    high_findings: int,
    policy_pass: bool,
) -> tuple[dict[str, dict[str, int | str]], int, list[str]]:
    values = {
        "securityBehavior": max(0, min(100, effective_score)),
        "packageProtocolConformance": coverage["coveragePercent"],
        "sourceDependencyProvenance": len(provenance_signals) * 25,
        "runtimeBehavior": 100 if runtime_verified else 0,
        # Integration completion belongs to coverage. Maintenance needs its own evidence.
        "maintenanceReliability": 0,
        "transparency": 100 if has_identity else 50,
    }
    evidence = {
        "securityBehavior": "static-findings",
        "packageProtocolConformance": "coverage",
        "sourceDependencyProvenance": "+".join(provenance_signals) or "no-provenance-evidence",
        "runtimeBehavior": "behavior-receipt" if runtime_verified else "no-behavior-receipt",
        "maintenanceReliability": "no-maintenance-evidence",
        "transparency": "redacted-evidence",
    }
    weighted_score = round(sum(values[name] * weight for name, weight in SCORE_DIMENSION_WEIGHTS.items()) / 100)
    reason_codes: list[str] = []
    if critical_findings or not policy_pass:
        weighted_score = 0
        reason_codes.append("score_capped_blocked")
    elif high_findings:
        weighted_score = min(weighted_score, 69)
        reason_codes.append("score_capped_high_risk")
    dimensions = {
        name: {"score": values[name], "weight": weight, "evidence": evidence[name]}
        for name, weight in SCORE_DIMENSION_WEIGHTS.items()
    }
    return dimensions, weighted_score, reason_codes


def _capability_snapshot(
    traces: list[Mapping[str, object]],
    declared_capabilities: tuple[str, ...] = (),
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
    declared = sorted({item for item in declared_capabilities if item})
    if not observed and not declared:
        return None
    body = {"declared": declared, "observed": sorted(observed)}
    return {
        **body,
        "digest": _json_hash(body),
        **({"stdioDiscoveryVerified": True} if stdio_discovery_verified else {}),
    }


def _capability_drift(
    snapshot: Mapping[str, object] | None,
    previous: Mapping[str, object] | None,
) -> dict[str, object]:
    if snapshot is None:
        return {"status": "unknown", "changedCapabilities": []}
    observed = snapshot.get("observed")
    observed_capabilities = (
        sorted(item for item in observed if isinstance(item, str)) if isinstance(observed, list) else []
    )
    result: dict[str, object] = {
        "status": "observed",
        "changedCapabilities": [],
        "observedCapabilities": observed_capabilities,
        "observedCapabilityDigest": snapshot.get("digest"),
    }
    if previous is None:
        return result
    previous_observed = previous.get("observed")
    if not isinstance(previous_observed, list) or not all(isinstance(item, str) for item in previous_observed):
        return result
    if "transport:stdio" in previous_observed and previous.get("stdioDiscoveryVerified") is not True:
        return {"status": "unknown", "changedCapabilities": []}
    current_set = set(observed_capabilities)
    previous_set = set(previous_observed)
    added = sorted(current_set - previous_set)
    removed = sorted(previous_set - current_set)
    result["status"] = "unchanged" if not added and not removed else "changed"
    result["changedCapabilities"] = [*(f"added:{item}" for item in added), *(f"removed:{item}" for item in removed)]
    if isinstance(previous.get("digest"), str):
        result["baselineCapabilityDigest"] = previous["digest"]
    return result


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
    incomplete_integrations = _incomplete_integrations(decision_result)
    critical_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.CRITICAL)
    high_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.HIGH)
    coverage = _coverage(decision_result, incomplete_integrations, profile)
    provenance_signals = collect_provenance_signals(decision_result, source_revision, package_digest)
    has_revision = SOURCE_REVISION_ASSERTED in provenance_signals
    has_digest = PACKAGE_DIGEST_ASSERTED in provenance_signals
    has_identity = has_revision or has_digest
    traces = redacted_verification_traces(verification)
    has_behavior_receipts = any(trace.get("transport") == "stdio" for trace in traces)
    runtime_verified = (
        verify_pass
        and verification is not None
        and verification.get("verify_pass") is True
        and any(successful_stdio_trace(trace) for trace in traces)
    )
    behavior_incomplete = (has_behavior_receipts and not runtime_verified) or failed_stdio_case(verification)
    capability_snapshot = (
        None
        if behavior_incomplete
        else _capability_snapshot(
            traces,
            result.declared_capabilities,
            stdio_discovery_verified=runtime_verified,
        )
    )
    now = now or datetime.now(timezone.utc)
    collected_at = _parse_timestamp(result.timestamp)
    if collected_at is not None and collected_at > now:
        collected_at = None
    age_limits = resolve_evidence_max_age_hours(evidence_max_age_hours)
    static_expires_at = _evidence_expiry(collected_at, age_limits["static"])
    static_freshness = _evidence_freshness(static_expires_at, now=now)
    remote_evidence = any(trace.get("transport") == "streamable-http" for trace in traces)
    behavior_expires_at = _evidence_expiry(collected_at, age_limits["behavior"]) if has_behavior_receipts else None
    remote_expires_at = _evidence_expiry(collected_at, age_limits["remote"]) if remote_evidence else None
    evidence_freshness = [static_freshness]
    if has_behavior_receipts:
        evidence_freshness.append(_evidence_freshness(behavior_expires_at, now=now))
    if remote_evidence:
        evidence_freshness.append(_evidence_freshness(remote_expires_at, now=now))
    freshness = "stale" if "stale" in evidence_freshness else "unknown" if "unknown" in evidence_freshness else "fresh"
    checks_complete = coverage["completedCheckCount"] == coverage["applicableCheckCount"]
    coverage_complete = checks_complete and not incomplete_integrations and coverage["analyzerGapCount"] == 0
    confidence = "medium" if has_identity else "low"
    if has_revision and has_digest and runtime_verified and coverage_complete and freshness == "fresh":
        confidence = "high"
    score_dimensions, security_score, score_reason_codes = _score_dimensions(
        effective_score=effective_score,
        coverage=coverage,
        has_identity=has_identity,
        provenance_signals=provenance_signals,
        runtime_verified=runtime_verified,
        critical_findings=critical_findings,
        high_findings=high_findings,
        policy_pass=policy_pass,
    )

    if critical_findings > 0 or not policy_pass:
        safety_gate = "blocked"
        tier = "blocked"
    elif freshness == "stale" or high_findings > 0 or incomplete_integrations or not checks_complete or not verify_pass:
        safety_gate = "review"
        tier = "reviewed"
    elif confidence == "high" and min(effective_score, coverage["coveragePercent"]) >= 90:
        safety_gate = "pass"
        tier = "verified"
    else:
        safety_gate = "pass"
        tier = "reviewed"

    reason_codes: list[str] = []
    if critical_findings:
        reason_codes.append("critical_finding")
    if not policy_pass:
        reason_codes.append("policy_failed")
    if high_findings:
        reason_codes.append("high_finding")
    if incomplete_integrations:
        reason_codes.append("incomplete_integration")
    elif coverage["analyzerGapCount"] > 0:
        reason_codes.append("analyzer_coverage_incomplete")
    if not checks_complete:
        reason_codes.append("check_coverage_incomplete")
    if not has_identity:
        reason_codes.append("source_identity_missing")
    elif not incomplete_integrations:
        reason_codes.append("source_identity_asserted")
    if not verify_pass:
        reason_codes.append("verification_failed")
    if runtime_verified:
        reason_codes.append("behavior_evidence_verified")
    if freshness == "stale":
        reason_codes.append("evidence_stale")
    elif freshness == "unknown":
        reason_codes.append("evidence_freshness_unknown")
    reason_codes.extend(score_reason_codes)
    if security_result is not None and security_result.findings != result.findings:
        reason_codes.append("repository_policy_applied")
    if not reason_codes:
        reason_codes.append("static_checks_complete")

    identity = {
        "artifactKind": "repository" if result.scope == "repository" else "plugin",
        "sourceRevision": source_revision,
        "releaseVersion": release_version,
        "packageDigest": package_digest,
        "surfaces": list(result.ecosystems),
    }
    evidence_core = {
        "type": "static",
        "producer": "plugin-scanner",
        "scannerVersion": __version__,
        "rulesetVersion": SECURITY_SCORE_VERSION,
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
                behavior_receipts.append(receipt)
        if behavior_receipts:
            behavior_core = {
                "type": "behavior",
                "producer": "plugin-scanner",
                "scannerVersion": __version__,
                "rulesetVersion": SECURITY_SCORE_VERSION,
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
                "producer": "plugin-scanner",
                "scannerVersion": __version__,
                "rulesetVersion": SECURITY_SCORE_VERSION,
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
            "safetyGate": safety_gate,
            "securityScore": effective_score,
            "weightedScore": security_score,
            "rawSecurityScore": raw_score,
            "scoreVersion": SECURITY_SCORE_VERSION,
            "scoreDimensions": score_dimensions,
            "confidence": confidence,
            "freshness": freshness,
            "tier": tier,
            "reasonCodes": reason_codes,
            "profile": profile,
        },
        "drift": _capability_drift(capability_snapshot, previous_capability_snapshot),
        "coverage": coverage,
        "artifactGraph": build_artifact_graph(result),
    }
    if capability_snapshot is not None:
        payload["capabilitySnapshot"] = capability_snapshot
    payload["resultHash"] = _json_hash(payload)
    return payload

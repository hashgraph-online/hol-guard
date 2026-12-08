"""Universal, source-bound result metadata shared by scanner consumers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import PackageSummary, ScanResult, Severity
from .score_registry import SCORE_DIMENSION_WEIGHTS, SECURITY_SCORE_VERSION
from .version import __version__

UNIVERSAL_RESULT_SCHEMA_VERSION = "universal-scan-result.v1"
EVIDENCE_TTL_DAYS = {"static": 30, "behavior": 7, "remote": 1}
_ARTIFACT_GRAPH_NODE_LIMIT = 512
_ARTIFACT_GRAPH_EDGE_LIMIT = 1024


def _json_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_timestamp(value: str) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=timezone.utc)


def _evidence_expiry(collected_at: str, evidence_type: str) -> str | None:
    timestamp = _parse_timestamp(collected_at)
    ttl_days = EVIDENCE_TTL_DAYS.get(evidence_type)
    if timestamp is None or ttl_days is None:
        return None
    return (timestamp + timedelta(days=ttl_days)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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
        if (status in complete_statuses and not failed_analyzers) or not_applicable:
            continue
        kind = {
            "unavailable": "analyzer_unavailable",
            "timed_out": "analyzer_timeout",
            "timeout": "analyzer_timeout",
            "failed": "analyzer_failed",
            "error": "analyzer_failed",
            "skipped": "analyzer_skipped",
        }.get(status, "analyzer_incomplete")
        analyzers = tuple(item.strip() for item in integration.metadata.get("analyzers", "").split(",") if item.strip())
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


def _coverage(result: ScanResult, incomplete_integrations: list[str]) -> dict[str, Any]:
    checks = [check for category in result.categories for check in category.checks if check.applicable]
    completed_checks = [check for check in checks if check.max_points > 0]
    total_points = sum(check.max_points for check in checks)
    covered_points = sum(min(check.max_points, max(0, check.points)) for check in checks)
    analyzer_gaps = _analyzer_gaps(result)
    return {
        "applicableCheckCount": len(checks),
        "completedCheckCount": len(completed_checks),
        "integrationCount": len(result.integrations),
        "incompleteIntegrationCount": len(incomplete_integrations),
        "pointsCovered": covered_points,
        "pointsAvailable": total_points,
        "coveragePercent": round(100 * covered_points / total_points) if total_points else 0,
        "analyzerGapCount": len(analyzer_gaps),
        "analyzerGaps": analyzer_gaps,
    }


def _score_dimensions(
    *,
    effective_score: int,
    coverage: dict[str, int],
    has_identity: bool,
    runtime_verified: bool,
    incomplete_integrations: list[str],
    critical_findings: int,
    high_findings: int,
    policy_pass: bool,
) -> tuple[dict[str, dict[str, int | str]], int, list[str]]:
    values = {
        "securityBehavior": max(0, min(100, effective_score)),
        "packageProtocolConformance": coverage["coveragePercent"],
        "sourceDependencyProvenance": 100 if has_identity else 0,
        "runtimeBehavior": 100 if runtime_verified else 0,
        "maintenanceReliability": 50 if incomplete_integrations else 100,
        "transparency": 100 if has_identity else 50,
    }
    evidence = {
        "securityBehavior": "static-findings",
        "packageProtocolConformance": "coverage",
        "sourceDependencyProvenance": "source-identity" if has_identity else "missing-identity",
        "runtimeBehavior": "behavior-receipt" if runtime_verified else "no-behavior-receipt",
        "maintenanceReliability": "integration-status",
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
    trace_entries: object,
    declared_capabilities: tuple[str, ...] = (),
) -> dict[str, object] | None:
    """Normalize declared and observed capability labels before hashing them."""
    observed: set[str] = set()
    if isinstance(trace_entries, list):
        for trace in trace_entries:
            if not isinstance(trace, Mapping):
                continue
            if trace.get("timed_out") is True or not trace.get("evidenceHash"):
                continue
            transport = trace.get("transport")
            if isinstance(transport, str) and transport:
                observed.add(f"transport:{transport}")
            capabilities = trace.get("capabilities")
            if isinstance(capabilities, list):
                observed.update(f"capability:{item}" for item in capabilities if isinstance(item, str) and item)
    declared = sorted({item for item in declared_capabilities if item})
    if not observed and not declared:
        return None
    body = {"declared": declared, "observed": sorted(observed)}
    return {**body, "digest": _json_hash(body)}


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
    current_set = set(observed_capabilities)
    previous_set = set(previous_observed)
    added = sorted(current_set - previous_set)
    removed = sorted(previous_set - current_set)
    result["status"] = "unchanged" if not added and not removed else "changed"
    result["changedCapabilities"] = [*(f"added:{item}" for item in added), *(f"removed:{item}" for item in removed)]
    if isinstance(previous.get("digest"), str):
        result["baselineCapabilityDigest"] = previous["digest"]
    return result


def _graph_package_id(package: PackageSummary, scan_root: Path) -> str | None:
    path = Path(package.manifest_path or package.root_path)
    try:
        relative = path.relative_to(scan_root)
    except ValueError:
        return None
    if ".." in relative.parts:
        return None
    return "package-" + _json_hash([package.ecosystem, package.package_kind, relative.as_posix()])


def _artifact_graph(result: ScanResult) -> dict[str, object]:
    """Associate detected packages with component kinds and hashed declarations."""
    root = Path(result.plugin_dir)
    packages: dict[str, PackageSummary] = {}
    truncated = False
    for package in result.packages:
        package_id = _graph_package_id(package, root)
        if package_id is None:
            truncated = True
        else:
            packages.setdefault(package_id, package)

    nodes: dict[str, dict[str, object]] = {"root": {"id": "root", "kind": "artifact", "artifactKind": result.scope}}
    edges: list[dict[str, str]] = []

    def add(parent: str, edge_type: str, node_id: str, **fields: str) -> bool:
        nonlocal truncated
        if len(edges) >= _ARTIFACT_GRAPH_EDGE_LIMIT or (
            node_id not in nodes and len(nodes) >= _ARTIFACT_GRAPH_NODE_LIMIT
        ):
            truncated = True
            return False
        nodes.setdefault(node_id, {"id": node_id, **fields})
        edges.append({"from": parent, "to": node_id, "type": edge_type})
        return True

    for package_id, package in sorted(packages.items()):
        if not add(
            "root",
            "contains",
            package_id,
            kind="package",
            ecosystem=package.ecosystem,
            packageKind=package.package_kind,
        ):
            break
        package_node = nodes[package_id]
        if package.name:
            package_node["name"] = package.name
        if package.version:
            package_node["version"] = package.version
        if package.components:
            package_node["components"] = sorted(set(package.components))
        if package.declared_capabilities:
            package_node["declaredCapabilities"] = sorted(set(package.declared_capabilities))
    for package_id, package in sorted(packages.items()):
        if package_id not in nodes:
            break
        for component in sorted(set(package.components)):
            surface_id = "surface-" + _json_hash([package_id, component])
            if not add(package_id, "exposes", surface_id, kind="surface", surfaceType=component):
                break
        for capability in sorted(set(package.declared_capabilities)):
            capability_id = "capability-" + _json_hash(capability)
            if not add(package_id, "declares", capability_id, kind="capability", value=capability):
                break

    return {"schemaVersion": "artifact-graph.v1", "nodes": list(nodes.values()), "edges": edges, "truncated": truncated}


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
) -> dict[str, Any]:
    """Build the consumer-facing metadata without exposing local paths or source content."""

    decision_result = security_result or result
    incomplete_integrations = _incomplete_integrations(decision_result)
    critical_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.CRITICAL)
    high_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.HIGH)
    coverage = _coverage(decision_result, incomplete_integrations)
    has_identity = bool(source_revision or package_digest)
    trace_entries = verification.get("traces") if isinstance(verification, Mapping) else None
    capability_snapshot = _capability_snapshot(trace_entries, result.declared_capabilities)
    has_behavior_evidence = isinstance(trace_entries, list) and any(
        isinstance(trace, Mapping)
        and trace.get("evidenceType", "behavior") == "behavior"
        and trace.get("transport") == "stdio"
        and trace.get("timed_out") is not True
        and bool(trace.get("evidenceHash"))
        for trace in trace_entries
    )
    runtime_verified = has_behavior_evidence and verify_pass
    confidence = (
        "high"
        if has_identity and runtime_verified and not incomplete_integrations and coverage["analyzerGapCount"] == 0
        else "medium"
        if has_identity
        else "low"
    )
    now = now or datetime.now(timezone.utc)
    static_expires_at = _evidence_expiry(result.timestamp, "static")
    static_freshness = _evidence_freshness(static_expires_at, now=now)
    remote_evidence = isinstance(trace_entries, list) and any(
        isinstance(trace, Mapping) and trace.get("evidenceType") == "remote" and bool(trace.get("evidenceHash"))
        for trace in trace_entries
    )
    behavior_expires_at = _evidence_expiry(result.timestamp, "behavior") if has_behavior_evidence else None
    remote_expires_at = _evidence_expiry(result.timestamp, "remote") if remote_evidence else None
    evidence_freshness = [static_freshness]
    if has_behavior_evidence:
        evidence_freshness.append(_evidence_freshness(behavior_expires_at, now=now))
    if remote_evidence:
        evidence_freshness.append(_evidence_freshness(remote_expires_at, now=now))
    freshness = "stale" if "stale" in evidence_freshness else "unknown" if "unknown" in evidence_freshness else "fresh"
    if freshness == "stale":
        confidence = "medium" if has_identity else "low"
    score_dimensions, security_score, score_reason_codes = _score_dimensions(
        effective_score=effective_score,
        coverage=coverage,
        has_identity=has_identity,
        runtime_verified=runtime_verified,
        incomplete_integrations=incomplete_integrations,
        critical_findings=critical_findings,
        high_findings=high_findings,
        policy_pass=policy_pass,
    )

    if critical_findings > 0 or not policy_pass:
        safety_gate = "blocked"
        tier = "blocked"
    elif freshness == "stale" or high_findings > 0 or incomplete_integrations or not verify_pass:
        safety_gate = "review"
        tier = "reviewed"
    elif has_identity and runtime_verified and security_score >= 90:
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
    if isinstance(verification, Mapping):
        traces = verification.get("traces")
        behavior_receipts: list[dict[str, object]] = []
        remote_receipts: list[dict[str, object]] = []
        if isinstance(traces, list):
            for trace in traces:
                if not isinstance(trace, Mapping):
                    continue
                capabilities = trace.get("capabilities")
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
                    if isinstance(trace.get("returncode"), int):
                        receipt["statusCode"] = trace["returncode"]
                    remote_receipts.append(receipt)
                else:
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
                "verificationPass": verification.get("verify_pass") is True,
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
        "artifactGraph": _artifact_graph(result),
    }
    if capability_snapshot is not None:
        payload["capabilitySnapshot"] = capability_snapshot
    payload["resultHash"] = _json_hash(payload)
    return payload

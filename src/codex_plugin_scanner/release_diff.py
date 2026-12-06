"""Safe release-to-release comparison for universal scanner results."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SCHEMA_VERSION = "release-diff.v1"


def _mapping(value: object) -> Mapping[str, object] | None:
    return value if isinstance(value, Mapping) else None


def _string_set(value: object) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {item for item in value if isinstance(item, str) and item}


def _universal(payload: Mapping[str, object]) -> Mapping[str, object] | None:
    value = _mapping(payload.get("universal"))
    if not value or value.get("schemaVersion") != "universal-scan-result.v1":
        return None
    return value


def _artifact(payload: Mapping[str, object]) -> Mapping[str, object] | None:
    universal = _universal(payload)
    return _mapping(universal.get("artifact")) if universal else None


def _findings(payload: Mapping[str, object]) -> dict[str, str]:
    universal = _universal(payload)
    if universal is None:
        return {}
    findings = universal.get("findings")
    if not isinstance(findings, list):
        findings = payload.get("findings")
    if not isinstance(findings, list):
        return {}
    result: dict[str, str] = {}
    for finding in findings:
        item = _mapping(finding)
        if not item:
            continue
        rule_id = item.get("ruleId")
        severity = item.get("severity")
        if isinstance(rule_id, str) and isinstance(severity, str):
            result[rule_id] = severity
    return result


def _capabilities(payload: Mapping[str, object]) -> set[str]:
    universal = _universal(payload)
    snapshot = _mapping(universal.get("capabilitySnapshot")) if universal else None
    if not snapshot:
        return set()
    return _string_set(snapshot.get("declared")) | _string_set(snapshot.get("observed"))


def _score(payload: Mapping[str, object]) -> int | None:
    universal = _universal(payload)
    decision = _mapping(universal.get("decision")) if universal else None
    value = decision.get("securityScore") if decision else None
    return value if isinstance(value, int) and 0 <= value <= 100 else None


def build_release_diff(
    current: Mapping[str, object],
    baseline: Mapping[str, object],
) -> dict[str, Any]:
    """Compare two valid universal result envelopes without exposing source content."""

    current_universal = _universal(current)
    baseline_universal = _universal(baseline)
    if current_universal is None or baseline_universal is None:
        return {
            "schemaVersion": SCHEMA_VERSION,
            "status": "unknown",
            "reason": "invalid_universal_result",
        }

    current_artifact = _artifact(current) or {}
    baseline_artifact = _artifact(baseline) or {}
    current_kind = current_artifact.get("artifactKind")
    baseline_kind = baseline_artifact.get("artifactKind")
    comparable = current_kind == baseline_kind and current_kind in {"plugin", "repository"}

    current_findings = _findings(current)
    baseline_findings = _findings(baseline)
    new_findings = sorted(set(current_findings) - set(baseline_findings))
    resolved_findings = sorted(set(baseline_findings) - set(current_findings))
    changed_findings = sorted(
        rule_id
        for rule_id in set(current_findings) & set(baseline_findings)
        if current_findings[rule_id] != baseline_findings[rule_id]
    )

    current_capabilities = _capabilities(current)
    baseline_capabilities = _capabilities(baseline)
    added_capabilities = sorted(current_capabilities - baseline_capabilities)
    removed_capabilities = sorted(baseline_capabilities - current_capabilities)
    current_score = _score(current)
    baseline_score = _score(baseline)

    changes = bool(
        new_findings
        or resolved_findings
        or changed_findings
        or added_capabilities
        or removed_capabilities
        or current_score != baseline_score
        or current_artifact.get("releaseVersion") != baseline_artifact.get("releaseVersion")
        or current_artifact.get("sourceRevision") != baseline_artifact.get("sourceRevision")
        or current_artifact.get("packageDigest") != baseline_artifact.get("packageDigest")
    )
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": "changed" if changes else "unchanged",
        "comparable": comparable,
        "current": {
            "sourceRevision": current_artifact.get("sourceRevision"),
            "releaseVersion": current_artifact.get("releaseVersion"),
            "packageDigest": current_artifact.get("packageDigest"),
            "artifactKind": current_kind,
            "securityScore": current_score,
        },
        "baseline": {
            "sourceRevision": baseline_artifact.get("sourceRevision"),
            "releaseVersion": baseline_artifact.get("releaseVersion"),
            "packageDigest": baseline_artifact.get("packageDigest"),
            "artifactKind": baseline_kind,
            "securityScore": baseline_score,
        },
        "scoreChange": (
            current_score - baseline_score if current_score is not None and baseline_score is not None else None
        ),
        "findings": {
            "new": new_findings,
            "resolved": resolved_findings,
            "severityChanged": changed_findings,
        },
        "capabilities": {
            "added": added_capabilities,
            "removed": removed_capabilities,
        },
    }

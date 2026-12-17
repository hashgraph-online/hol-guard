"""Safe release-to-release comparison for universal scanner results."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence

from .artifact_graph import ArtifactGraphUnavailableError, public_capability_groups
from .capabilities import public_observation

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
    artifact = _mapping(value.get("artifact"))
    decision = _mapping(value.get("decision"))
    coverage = _mapping(value.get("coverage"))
    if (
        artifact is None
        or decision is None
        or coverage is None
        or artifact.get("artifactKind") not in {"plugin", "repository"}
        or not all(key in artifact for key in ("sourceRevision", "releaseVersion", "packageDigest", "surfaces"))
        or not isinstance(decision.get("securityScore"), int)
        or not isinstance(coverage.get("coveragePercent"), int)
    ):
        return None
    return value


def _artifact(payload: Mapping[str, object]) -> Mapping[str, object] | None:
    universal = _universal(payload)
    return _mapping(universal.get("artifact")) if universal else None


def _findings(payload: Mapping[str, object]) -> dict[tuple[str, str | None, int | None], dict[str, int]]:
    universal = _universal(payload)
    if universal is None:
        return {}
    findings = universal.get("findings")
    if not isinstance(findings, list):
        findings = payload.get("findings")
    if not isinstance(findings, list):
        return {}
    result: dict[tuple[str, str | None, int | None], dict[str, int]] = defaultdict(dict)
    for finding in findings:
        item = _mapping(finding)
        if not item:
            continue
        rule_id = item.get("ruleId")
        severity = item.get("severity")
        if isinstance(rule_id, str) and isinstance(severity, str):
            file_path = item.get("filePath")
            line_number = item.get("lineNumber")
            key = (
                rule_id,
                file_path if isinstance(file_path, str) else None,
                line_number if isinstance(line_number, int) else None,
            )
            result[key][severity] = result[key].get(severity, 0) + 1
    return result


def _finding_sort_key(key: tuple[str, str | None, int | None]) -> tuple[str, bool, str, bool, int]:
    rule_id, file_path, line_number = key
    return (rule_id, file_path is not None, file_path or "", line_number is not None, line_number or 0)


def _capabilities(payload: Mapping[str, object]) -> tuple[set[str], set[str]] | None:
    universal = _universal(payload)
    if not universal:
        return None
    evidence = universal.get("evidence")
    if isinstance(evidence, list):
        for entry in evidence:
            if not isinstance(entry, Mapping) or entry.get("type") != "behavior":
                continue
            receipts = entry.get("receipts")
            if entry.get("verificationPass") is False or (
                isinstance(receipts, list)
                and any(
                    isinstance(receipt, Mapping)
                    and receipt.get("transport") == "stdio"
                    and (
                        receipt.get("discoveryComplete") is not True
                        or type(receipt.get("exitCode", 0)) is not int
                        or receipt.get("exitCode", 0) != 0
                    )
                    for receipt in receipts
                )
            ):
                return None
    snapshot = _mapping(universal.get("capabilitySnapshot"))
    if not snapshot:
        return None
    declared = snapshot.get("declared")
    observed = snapshot.get("observed")
    if not isinstance(declared, list) or not isinstance(observed, list) or not all(map(public_observation, observed)):
        return None
    return _string_set(declared), _string_set(observed)


def _tool_inventories(universal: Mapping[str, object]) -> list[str] | None:
    evidence = universal.get("evidence")
    if not isinstance(evidence, list):
        return None
    inventories = []
    for entry in evidence:
        if not isinstance(entry, Mapping) or entry.get("type") != "behavior":
            continue
        receipts = entry.get("receipts")
        if entry.get("verificationPass") is not True or entry.get("redactionState") != "redacted":
            return None
        if not isinstance(receipts, list) or not receipts:
            return None
        for receipt in receipts:
            if not isinstance(receipt, Mapping):
                return None
            digest = receipt.get("toolInventorySha256")
            capabilities = receipt.get("capabilities")
            if (
                receipt.get("transport") != "stdio"
                or receipt.get("discoveryComplete") is not True
                or type(receipt.get("exitCode", 0)) is not int
                or receipt.get("exitCode", 0) != 0
                or receipt.get("timedOut") is not False
                or receipt.get("redacted") is not True
                or not isinstance(capabilities, list)
                or any(not isinstance(value, str) for value in capabilities)
            ):
                return None
            if "tools" not in capabilities and digest is None:
                continue
            if "tools" not in capabilities or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
                return None
            inventories.append(digest)
    return sorted(inventories) or None


def _score(payload: Mapping[str, object]) -> int | None:
    universal = _universal(payload)
    decision = _mapping(universal.get("decision")) if universal else None
    value = decision.get("securityScore") if decision else None
    return value if type(value) is int and 0 <= value <= 100 else None


def _score_comparison_basis(universal: Mapping[str, object]) -> tuple[str, str | int] | None:
    decision = _mapping(universal.get("decision")) or {}
    coverage = _mapping(universal.get("coverage")) or {}
    version = decision.get("scoreVersion")
    if not isinstance(version, str) or not version.strip():
        return None

    # Preserve comparisons between older reports. A legacy percentage can never
    # match a fingerprint, and malformed fingerprints must not use the fallback.
    if "coverageFingerprint" in coverage:
        fingerprint = coverage["coverageFingerprint"]
        if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            return version, fingerprint
        return None
    percent = coverage.get("coveragePercent")
    if type(percent) is int and 0 <= percent <= 100:
        return version, percent
    return None


def build_release_diff(
    current: Mapping[str, object],
    baseline: Mapping[str, object],
    *,
    capability_filter: Callable[[Sequence[Sequence[str]], bool], list[list[str]]] = lambda groups, snapshot: (
        public_capability_groups(groups, snapshot=snapshot)
    ),
) -> dict[str, object]:
    """Compare two valid universal result envelopes without exposing source content."""

    current_universal = _universal(current)
    baseline_universal = _universal(baseline)
    if current_universal is None or baseline_universal is None:
        return {
            "schemaVersion": SCHEMA_VERSION,
            "status": "unknown",
            "comparable": False,
            "current": {
                "sourceRevision": None,
                "releaseVersion": None,
                "packageDigest": None,
                "artifactKind": None,
                "securityScore": None,
            },
            "baseline": {
                "sourceRevision": None,
                "releaseVersion": None,
                "packageDigest": None,
                "artifactKind": None,
                "securityScore": None,
            },
            "scoreChange": None,
            "findings": {"new": [], "resolved": [], "severityChanged": []},
            "capabilities": {"status": "unknown", "added": [], "removed": []},
            "reason": "invalid_universal_result",
            "mcpToolInventory": "unknown",
        }

    current_artifact = _artifact(current) or {}
    baseline_artifact = _artifact(baseline) or {}
    current_kind = current_artifact.get("artifactKind")
    baseline_kind = baseline_artifact.get("artifactKind")
    comparable = current_kind == baseline_kind and current_kind in {"plugin", "repository"}

    current_findings = _findings(current)
    baseline_findings = _findings(baseline)

    def occurrence_items(
        source: dict[tuple[str, str | None, int | None], dict[str, int]],
        other: dict[tuple[str, str | None, int | None], dict[str, int]],
    ) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for key in sorted(set(source) | set(other), key=_finding_sort_key):
            rule_id, file_path, line_number = key
            if key in source and key in other and set(source[key]) != set(other[key]):
                continue
            for severity in sorted(source.get(key, {})):
                count = source[key][severity] - other.get(key, {}).get(severity, 0)
                if count > 0:
                    items.append(
                        {
                            "ruleId": rule_id,
                            "severity": severity,
                            "filePath": file_path,
                            "lineNumber": line_number,
                            "count": count,
                        }
                    )
        return items

    new_findings = occurrence_items(current_findings, baseline_findings)
    resolved_findings = occurrence_items(baseline_findings, current_findings)
    changed_findings: list[dict[str, object]] = []
    for key in sorted(set(current_findings) & set(baseline_findings), key=_finding_sort_key):
        current_severities = current_findings[key]
        baseline_severities = baseline_findings[key]
        if set(current_severities) == set(baseline_severities):
            continue
        changed_findings.append(
            {
                "ruleId": key[0],
                "filePath": key[1],
                "lineNumber": key[2],
                "from": baseline_severities,
                "to": current_severities,
            }
        )

    current_snapshot = _capabilities(current)
    baseline_snapshot = _capabilities(baseline)
    capabilities_known = False
    projection_unavailable = False
    added_capabilities: list[str] = []
    removed_capabilities: list[str] = []
    if current_snapshot is not None and baseline_snapshot is not None:
        current_declared, current_observed = current_snapshot
        baseline_declared, baseline_observed = baseline_snapshot
        groups = (sorted(current_declared), sorted(baseline_declared))
        try:
            public = capability_filter(groups, True)
        except ArtifactGraphUnavailableError:
            projection_unavailable = True
            public = []
        # Older snapshots may contain private data. Do not replay it as a removal.
        capabilities_known = (
            len(public) == 2
            and all(
                set(filtered) == original
                for filtered, original in zip(public, (current_declared, baseline_declared), strict=True)
            )
            and bool(current_observed) == bool(baseline_observed)
        )
        if capabilities_known:
            current_capabilities = current_declared | current_observed
            baseline_capabilities = baseline_declared | baseline_observed
            added_capabilities = sorted(current_capabilities - baseline_capabilities)
            removed_capabilities = sorted(baseline_capabilities - current_capabilities)
    current_score = _score(current)
    baseline_score = _score(baseline)
    current_basis = _score_comparison_basis(current_universal)
    score_change = None
    if (
        comparable
        and current_score is not None
        and baseline_score is not None
        and current_basis is not None
        and current_basis == _score_comparison_basis(baseline_universal)
    ):
        score_change = current_score - baseline_score

    tool_inventory = "unknown"
    if comparable and capabilities_known:
        before = _tool_inventories(baseline_universal)
        after = _tool_inventories(current_universal)
        if before and after:
            tool_inventory = "unchanged" if before == after else "changed"
    changes = bool(
        new_findings
        or tool_inventory == "changed"
        or resolved_findings
        or changed_findings
        or added_capabilities
        or removed_capabilities
        or score_change
        or current_kind != baseline_kind
        or current_artifact.get("releaseVersion") != baseline_artifact.get("releaseVersion")
        or current_artifact.get("sourceRevision") != baseline_artifact.get("sourceRevision")
        or current_artifact.get("packageDigest") != baseline_artifact.get("packageDigest")
    )
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": "changed" if changes else "unknown" if projection_unavailable else "unchanged",
        **({"reason": "capability_projection_unavailable"} if projection_unavailable else {}),
        "mcpToolInventory": tool_inventory,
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
        "scoreChange": score_change,
        "findings": {
            "new": new_findings,
            "resolved": resolved_findings,
            "severityChanged": changed_findings,
        },
        "capabilities": {
            "status": "compared" if capabilities_known else "unknown",
            "added": added_capabilities,
            "removed": removed_capabilities,
        },
    }

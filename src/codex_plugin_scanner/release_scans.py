"""Run static scans only after checking both releases in this process."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from .capability_snapshot import json_hash
from .guard.mdm.runtime_request import runtime_answer
from .guard.schemas.release_scan import measured_scan
from .models import ScanOptions, ScanResult
from .policy import build_rule_inventory, evaluate_policy
from .release_skill_tools import skill_tools
from .rules import list_rule_specs
from .score_registry import ReleaseFacts
from .suppressions import compute_effective_score
from .universal_result import (
    UNIVERSAL_RESULT_SCHEMA_VERSION,
    _coverage,
    _dimension_evidence,
    build_scan_decision_metadata,
)
from .version import __version__

_SCHEMA = "guard.scanner-release-scans.v1"


_DECLARATIONS = "guard.release-declarations.v1"
_GROUPS = {"commands", "dependencies", "endpoints", "hooks", "lockfiles", "other", "scopes", "scripts", "tools"}


def _fingerprints(source: dict[str, object]) -> dict[str, str] | None:
    try:
        answer = runtime_answer(
            "native-scanner-release-declarations-v1",
            "scanner-release-declarations",
            json.dumps({"schema": _DECLARATIONS, **source}, ensure_ascii=False, separators=(",", ":")),
            output_limit=2048,
            timeout_seconds=5,
            bounded_input=True,
        )
    except (OSError, ValueError, RuntimeError):
        return None
    if not answer or answer.get("schema") != _DECLARATIONS or answer.get("digest") != source["digest"]:
        return None
    groups = answer.get("groups")
    if not isinstance(groups, dict) or not all(
        key in _GROUPS and isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
        for key, value in groups.items()
    ):
        return None
    try:
        tools = skill_tools(cast(str, source["snapshot"]))
    except (ValueError, RecursionError):
        return None
    if tools:
        groups["tools"] = json_hash([groups.get("tools"), tools])
    return groups


def _changes(inputs: list[dict[str, object]]) -> dict[str, object]:
    # Each verified tree fits the native request budget independently.
    before, after = map(_fingerprints, inputs)
    if before is None or after is None:
        return {"schema": _DECLARATIONS, "status": "unavailable", "changedGroups": []}
    changed = sorted(key for key in _GROUPS if before.get(key) != after.get(key))
    status = "changes_detected" if changed else "none_detected"
    return {"schema": _DECLARATIONS, "status": status, "changedGroups": changed}


def _scan(
    tree: Path, commit: Path, revision: str, checkout_name: str, inputs: list[dict[str, object]] | None = None
) -> tuple[ScanResult, dict[str, object], int]:
    # The comparison uses static findings and coverage, not trust report scores.
    options = ScanOptions(include_trust=False)
    result, measurement, root = measured_scan(tree, revision, commit, options, checkout_name=checkout_name)
    coverage = _coverage(result, "static")

    def relative(value: str | None) -> str:
        if not value:
            return ""
        path = Path(value)
        return str(path.relative_to(root) if path.is_absolute() else path)

    packages: dict[tuple[str, ...], bool] = {}
    declarations: set[tuple[str, tuple[str, ...]]] = set()
    pending = [result]
    skipped = 0
    while pending:
        scan = pending.pop()
        pending.extend(scan.plugin_results)
        # Repository labels are a capped union of the entries visited below.
        # Keep leaf-only declarations, including embedded skills and MCP servers.
        if scan.declared_capabilities and not scan.plugin_results and len(scan.packages) <= 1:
            declarations.add((json_hash(["scan", relative(scan.plugin_dir)]), scan.declared_capabilities))
        skipped += len(scan.skipped_targets)
        for package in scan.packages:
            key = (
                package.ecosystem,
                package.package_kind,
                relative(package.root_path),
                relative(package.manifest_path),
                package.name or "",
                relative(package.marketplace_manifest_path),
                package.marketplace_entry_name or "",
            )
            declarations.add((json_hash(key), package.declared_capabilities))
            packages[key] = packages.get(key, False) or package.dependencies_incomplete
    row: dict[str, object] = {
        "revision": revision,
        "snapshot": measurement.binding()["measuredSha256"],
        "coverage": coverage["coverageFingerprint"],
        "packages": json_hash([result.scope, sorted(packages)]),
        "targets": len(packages),
        "applicable": coverage["applicableCheckCount"],
        "completed": coverage["completedCheckCount"],
        "points": coverage["pointsAvailable"],
        "gaps": coverage["analyzerGapCount"],
        "incomplete": coverage["incompleteIntegrationCount"] + sum(packages.values()),
        "skipped": skipped,
        "findings": [
            (json_hash([f.source, f.rule_id, f.category, relative(f.file_path)]), f.severity.value)
            for f in result.findings
        ],
    }
    if inputs is not None:
        inputs.append(
            {
                "snapshot": measurement.package_bytes.decode("utf-8"),
                "digest": row["snapshot"],
                "packages": sorted(declarations),
            }
        )
    return result, row, coverage["pointsCovered"]


def _assessment(
    result: ScanResult, history: dict[str, object], summary: dict[str, object], facts: ReleaseFacts
) -> dict[str, object]:
    # Apply the default policy to the current commit without loading exported suppressions.
    inventory = build_rule_inventory(result.findings, {spec.rule_id for spec in list_rule_specs()})
    policy = evaluate_policy(result.findings, "default", rule_inventory=inventory)
    revision = str(summary["currentRevision"])
    snapshot = str(summary["currentSnapshotSha256"])
    meta = build_scan_decision_metadata(
        result,
        profile="static",
        policy_pass=policy.policy_pass,
        verify_pass=False,
        raw_score=result.score,
        effective_score=compute_effective_score(result),
        source_revision=revision,
        package_digest=snapshot,
        release=facts,
    )
    if meta.decision["freshness"] != "fresh" or meta.coverage["coverageFingerprint"] != summary["coverageFingerprint"]:
        raise ValueError
    expiry = datetime.fromtimestamp(cast(int, history["expiresAt"]), timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise ValueError
    surfaces = sorted(set(result.ecosystems))
    surface = {"surfaceDigest": json_hash(["scanner-surfaces.v1", surfaces])} if surfaces else {}
    artifact = {
        "artifactKind": "repository" if result.scope == "repository" else "plugin",
        "sourceRevision": revision,
        "packageDigest": snapshot,
        "releaseVersion": None,
        "surfaces": surfaces,
        **surface,
    }
    comparison = {
        **summary,
        "previousPoints": facts.previous_points,
        **{
            key: history[key]
            for key in (
                "previousArtifactSha256",
                "currentArtifactSha256",
                "previousPublishedAt",
                "currentPublishedAt",
                "commitsAhead",
                "checkedAt",
            )
        },
    }
    receipt = {
        "type": "static",
        "producer": "plugin-scanner",
        "scannerVersion": __version__,
        "rulesetVersion": meta.decision["scoreVersion"],
        "sourceRevision": revision,
        "packageDigest": snapshot,
        "collectedAt": result.timestamp,
        "expiresAt": expiry.isoformat().replace("+00:00", "Z"),
        "redactionState": "redacted",
        "coverage": meta.coverage,
        "releaseComparison": comparison,
        **surface,
    }
    entry = {**receipt, "evidenceHash": json_hash(receipt)}
    # The public comparison intentionally excludes package names, paths, messages and raw tool descriptions.
    payload: dict[str, object] = {
        "schemaVersion": UNIVERSAL_RESULT_SCHEMA_VERSION,
        "artifact": artifact,
        "evidence": [entry],
        "dimensionEvidence": _dimension_evidence([entry], meta.coverage, meta.decision, result, False),
        "decision": {
            **meta.decision,
            "profile": "static",
            "eligibility": "eligible",
        },
        "coverage": meta.coverage,
        "drift": {"status": "unknown", "changedCapabilities": []},
    }
    return {**payload, "resultHash": json_hash(payload)}


def compare_sources(history: dict[str, object], paths: list[Path], checkout_name: str) -> dict[str, object]:
    try:
        inputs: list[dict[str, object]] = []
        prior, previous, prior_points = _scan(
            paths[0], paths[1], str(history["previousRevision"]), checkout_name, inputs
        )
        result, current, current_points = _scan(
            paths[2], paths[3], str(history["currentRevision"]), checkout_name, inputs
        )
        request = {
            "schema": _SCHEMA,
            "checked": history["checkedAt"],
            "expires": history["expiresAt"],
            "previous": previous,
            "current": current,
        }
        answer = runtime_answer(
            "native-scanner-release-scans-v1",
            "scanner-release-scans",
            json.dumps(request, separators=(",", ":")),
            output_limit=2048,
            timeout_seconds=5,
            bounded_input=True,
        )
        if answer and answer.get("schema") == _SCHEMA:
            if answer.get("status") == "unknown" and answer.get("reason") in (
                "incomplete_scan",
                "checks_changed",
                "package_scope_changed",
            ):
                return {"schema": _SCHEMA, "status": "unknown", "reason": answer["reason"]}
            expected = {
                "schema": _SCHEMA,
                "status": "compared",
                "profile": "static",
                "previousRevision": previous["revision"],
                "currentRevision": current["revision"],
                "previousSnapshotSha256": previous["snapshot"],
                "currentSnapshotSha256": current["snapshot"],
                "coverageFingerprint": current["coverage"],
                "packageScopeSha256": current["packages"],
                "checks": current["completed"],
                "expiresAt": history["expiresAt"],
            }
            fields = ("new", "retained", "newHighOrCritical", "noLongerObserved")
            if all(answer.get(key) == value for key, value in expected.items()) and all(
                type(count := answer.get(key)) is int and 0 <= count <= 262144 for key in fields
            ):
                added, retained, severe, gone = (cast(int, answer[key]) for key in fields)
                before = Counter(cast(list[tuple[str, str]], previous["findings"]))
                after = Counter(cast(list[tuple[str, str]], current["findings"]))
                additions = after - before
                if (
                    added != sum(additions.values())
                    or retained != len(result.findings) - added
                    or gone != len(prior.findings) - retained
                    or severe != sum(n for (_, level), n in additions.items() if level in {"high", "critical"})
                ):
                    raise ValueError
                summary = {**expected, **{key: answer[key] for key in fields}}
                summary["declarationChanges"] = _changes(inputs)
                facts = ReleaseFacts(
                    added,
                    prior_points,
                    current_points,
                    cast(int, current["points"]),
                    previous["snapshot"] != current["snapshot"],
                )
                return {**summary, "universal": _assessment(result, history, summary, facts)}
    except (OSError, ValueError, RuntimeError):
        pass
    return {"schema": _SCHEMA, "status": "unknown", "reason": "source_scan_unavailable"}

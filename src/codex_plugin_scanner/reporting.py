"""Structured report formatters for scan results."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime

from .contributor_review import build_contributor_review, contributor_review_lines
from .dependency_declarations import dependency_source_counts
from .guard_coverage_bridge import (
    COVERAGE_UNSET,
    CoverageInput,
    resolve_coverage_presentation,
)
from .host_formats import host_format_lines
from .markdown_support import escape_markdown_text
from .models import GRADE_LABELS, SEVERITY_ORDER, Finding, ScanResult, Severity
from .models import should_fail_for_severity as should_fail_for_severity
from .release_diff import build_release_diff
from .rules import get_rule_docs_url, get_rule_spec
from .rules.analyzer_guidance import ANALYZER_GUIDANCE
from .rules.package_guidance import PACKAGE_GUIDANCE
from .sarif_projection import project_sarif
from .universal_result import build_universal_result
from .verification import VerificationResult, build_verification_payload
from .version import __version__

_RERUN_GUIDANCE = "Rerun the original plugin-scanner command from the directory where you ran it."
_REVIEW_AREAS = {
    "SCAN_RESOURCE_BUDGET_EXCEEDED": "Review the package size and scan limits.",
    "UNINSPECTED_PACKAGED_ARCHIVE": "Review the archives in the release package.",
    "CISCO-SCANNER-UNAVAILABLE": "Check the skill analyzer installation in the scan environment.",
    "CISCO-MCP-SCANNER-FAILED": "Check the MCP analyzer run in the scan environment.",
    "CISCO-MCP-SCANNER-UNAVAILABLE": "Check the MCP analyzer installation in the scan environment.",
}


def _finding_summary(finding: Finding) -> str:
    """Point to the affected package or configuration without inventing a source file."""
    summary = finding.description or finding.title
    area = _REVIEW_AREAS.get(finding.rule_id) if not finding.file_path else None
    if not finding.file_path and finding.rule_id.startswith("PACKAGED_ARCHIVE_"):
        area = "Review the bundled tar archives in the release package."
    return f"{summary} {area}" if area else summary


def _sorted_findings(findings: tuple[Finding, ...]) -> list[Finding]:
    return sorted(findings, key=lambda finding: SEVERITY_ORDER[finding.severity], reverse=True)


def _finding_explanation(finding: Finding, *, surface: str) -> dict[str, object]:
    """Attach stable, public remediation context to every serialized finding."""

    spec = get_rule_spec(finding.rule_id)
    guide = spec or PACKAGE_GUIDANCE.get(finding.rule_id) or ANALYZER_GUIDANCE.get(finding.rule_id)
    docs_url = get_rule_docs_url(finding.rule_id)
    confidence = "medium" if finding.source.startswith("cisco-") else "high"
    if finding.review_gap is not None:
        confidence = "low"
    location: dict[str, object] = {}
    if finding.file_path:
        location["filePath"] = finding.file_path
    if finding.line_number:
        location["lineNumber"] = finding.line_number
    return {
        "stableId": finding.rule_id,
        "confidence": confidence,
        "surface": surface,
        "evidenceLocation": location,
        "summary": _finding_summary(finding),
        "safeExample": (
            guide.safe_example
            if guide is not None
            else f"Use a documented safe configuration that avoids {finding.title.lower()}, then rerun the scanner."
        ),
        "dangerousExample": (
            guide.dangerous_example
            if guide is not None
            else f"Ship with {finding.title.lower()} present or enabled without reviewing its impact."
        ),
        "docsUrl": docs_url,
        "fixable": bool(spec and spec.fixable),
    }


def _finding_payload(finding: Finding, *, surface: str, include_category: bool) -> dict[str, object]:
    payload: dict[str, object] = {
        "ruleId": finding.rule_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "description": finding.description,
        "remediation": f"{finding.remediation or 'Review the finding and its safe example.'} {_RERUN_GUIDANCE}",
        "filePath": finding.file_path,
        "lineNumber": finding.line_number,
        "source": finding.source,
        "explanation": _finding_explanation(finding, surface=surface),
    }
    if include_category:
        payload["category"] = finding.category
    if finding.review_gap is not None:
        payload["reviewGap"] = finding.review_gap.value
    return payload


def serialize_scan_trust(result: ScanResult) -> dict[str, object]:
    report = result.trust_report
    if report is None:
        return {
            "total": 0.0,
            "execution": {"includeExternal": False, "computedAt": result.timestamp},
            "domains": [],
        }
    return {
        "total": report.total,
        "execution": {
            "includeExternal": report.include_external,
            "computedAt": report.computed_at,
        },
        "domains": [
            {
                "domain": domain.domain,
                "label": domain.label,
                "score": domain.score,
                "spec": {
                    "id": domain.spec_id,
                    "version": domain.spec_version,
                    "path": domain.spec_path,
                    "derivedFrom": list(domain.derived_from),
                },
                "profile": {
                    "id": domain.profile_id,
                    "version": domain.profile_version,
                },
                "adapters": [
                    {
                        "id": adapter.adapter_id,
                        "label": adapter.label,
                        "weight": adapter.weight,
                        "contributionMode": adapter.contribution_mode,
                        "applicable": adapter.applicable,
                        "emitted": adapter.emitted,
                        "includedInDenominator": adapter.included_in_denominator,
                        "score": adapter.score,
                        "components": [
                            {
                                "key": component.key,
                                "score": component.score,
                                "rationale": component.rationale,
                                "evidence": list(component.evidence),
                            }
                            for component in adapter.components
                        ],
                    }
                    for adapter in domain.adapters
                ],
            }
            for domain in report.domains
        ],
    }


def build_json_payload(
    result: ScanResult,
    *,
    profile: str = "default",
    policy_pass: bool = True,
    verify_pass: bool | None = None,
    raw_score: int | None = None,
    effective_score: int | None = None,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: VerificationResult | None = None,
    previous_capability_snapshot: dict[str, object] | None = None,
    release_baseline: dict[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
) -> dict[str, object]:
    """Convert a scan result into a JSON-serializable payload."""

    resolved_verify_pass = (
        verification.verify_pass if verification is not None and verify_pass is None else verify_pass is not False
    )
    payload: dict[str, object] = {
        "schema_version": "scan-result.v1",
        "contributorReview": build_contributor_review(result),
        "tool_version": __version__,
        "profile": profile,
        "policy_pass": policy_pass,
        "verify_pass": resolved_verify_pass,
        "scope": result.scope,
        "score": result.score,
        "raw_score": result.score if raw_score is None else raw_score,
        "effective_score": result.score if effective_score is None else effective_score,
        "grade": result.grade,
        "ecosystems": list(result.ecosystems),
        "packages": [
            {
                "ecosystem": package.ecosystem,
                "packageKind": package.package_kind,
                "rootPath": package.root_path,
                "manifestPath": package.manifest_path,
                "name": package.name,
                "version": package.version,
                **({"hostFormat": package.host_format} if package.host_format else {}),
            }
            for package in result.packages
        ],
        "summary": {
            "gradeLabel": GRADE_LABELS.get(result.grade, "Unknown"),
            "findings": result.severity_counts,
            "integrations": [
                {
                    "name": integration.name,
                    "status": integration.status,
                    "message": integration.message,
                    "findingsCount": integration.findings_count,
                    "metadata": integration.metadata,
                }
                for integration in result.integrations
            ],
        },
        "trust": serialize_scan_trust(result),
        "categories": [
            {
                "name": category.name,
                "score": sum(check.points for check in category.checks),
                "max": sum(check.max_points for check in category.checks),
                "checks": [
                    {
                        "name": check.name,
                        "passed": check.passed,
                        "points": check.points,
                        "maxPoints": check.max_points,
                        "message": check.message,
                        "findings": [
                            _finding_payload(finding, surface=result.scope, include_category=False)
                            for finding in check.findings
                        ],
                    }
                    for check in category.checks
                ],
            }
            for category in result.categories
        ],
        "findings": [
            _finding_payload(finding, surface=result.scope, include_category=True)
            for finding in _sorted_findings(result.findings)
        ],
        "timestamp": result.timestamp,
        "pluginDir": result.plugin_dir,
        "universal": build_universal_result(
            result,
            profile=profile,
            policy_pass=policy_pass,
            verify_pass=resolved_verify_pass,
            raw_score=result.score if raw_score is None else raw_score,
            effective_score=result.score if effective_score is None else effective_score,
            security_result=security_result,
            source_revision=source_revision,
            release_version=release_version,
            package_digest=package_digest,
            verification=build_verification_payload(verification) if verification is not None else None,
            previous_capability_snapshot=previous_capability_snapshot,
            now=now,
            evidence_max_age_hours=evidence_max_age_hours,
        ),
    }
    if verification is not None:
        payload["verification"] = build_verification_payload(verification)
    if release_baseline is not None:
        payload["releaseDiff"] = build_release_diff(payload, release_baseline)
    if result.scope == "repository":
        payload["repository"] = {
            "marketplaceFile": result.marketplace_file,
            "localPluginCount": len(result.plugin_results),
        }
        payload["plugins"] = [
            {
                "name": plugin.plugin_name or plugin.plugin_dir.rsplit("/", 1)[-1],
                "pluginDir": plugin.plugin_dir,
                "score": plugin.score,
                "grade": plugin.grade,
                "trust": serialize_scan_trust(plugin),
                "summary": {
                    "findings": plugin.severity_counts,
                    "integrations": [
                        {
                            "name": integration.name,
                            "status": integration.status,
                            "message": integration.message,
                            "findingsCount": integration.findings_count,
                            "metadata": integration.metadata,
                        }
                        for integration in plugin.integrations
                    ],
                },
            }
            for plugin in result.plugin_results
        ]
        payload["skippedTargets"] = [
            {
                "name": skipped.name,
                "reason": skipped.reason,
                "sourcePath": skipped.source_path,
            }
            for skipped in result.skipped_targets
        ]
    guard_coverage = resolve_coverage_presentation(result, coverage_presentation)
    if guard_coverage is not None:
        payload["guardCoverage"] = guard_coverage.bridge
    return payload


def format_json(
    result: ScanResult,
    *,
    profile: str = "default",
    policy_pass: bool = True,
    verify_pass: bool = True,
    raw_score: int | None = None,
    effective_score: int | None = None,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: VerificationResult | None = None,
    previous_capability_snapshot: dict[str, object] | None = None,
    release_baseline: dict[str, object] | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
) -> str:
    """Render a scan result as indented JSON."""

    return json.dumps(
        build_json_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            verify_pass=verify_pass,
            raw_score=raw_score,
            effective_score=effective_score,
            security_result=security_result,
            source_revision=source_revision,
            release_version=release_version,
            package_digest=package_digest,
            verification=verification,
            previous_capability_snapshot=previous_capability_snapshot,
            release_baseline=release_baseline,
            evidence_max_age_hours=evidence_max_age_hours,
        ),
        indent=2,
    )


def format_markdown(result: ScanResult, *, coverage_presentation: CoverageInput = COVERAGE_UNSET) -> str:
    """Render a scan result as a markdown report."""

    lines = [
        "# Plugin Scanner Report",
        "",
        f"- {'Repository' if result.scope == 'repository' else 'Plugin'}: `{escape_markdown_text(result.plugin_dir)}`",
        f"- Score: **{result.score}/100**",
        f"- Grade: **{result.grade} - {GRADE_LABELS.get(result.grade, 'Unknown')}**",
        f"- Trust: **{result.trust_report.total if result.trust_report else 0.0}/100**",
        f"- Ecosystems: **{escape_markdown_text(', '.join(result.ecosystems) if result.ecosystems else 'unknown')}**",
        "",
        "## Findings Summary",
        "",
    ]
    for severity in Severity:
        lines.append(f"- {severity.value.title()}: {result.severity_counts.get(severity.value, 0)}")

    lines += host_format_lines([(p.ecosystem, p.host_format) for p in result.packages if p.host_format])
    sources = dependency_source_counts(result)
    if sources:
        lines += [
            "",
            "## Dependency declarations",
            "",
            f"Direct references {sources['direct']} · Local references {sources['local']} · "
            f"Exact versions {sources['exact']} · Other requirements {sources['other']}",
            "",
            "Counts cover scopes in package.json and pyproject.toml. Check lockfiles for resolved versions.",
        ]
        if sources["direct"]:
            lines.append("Review direct URLs and Git sources before installing. Check the expected digest or commit.")

    if result.scope == "repository":
        lines += ["", "## Local Plugins", ""]
        for plugin in result.plugin_results:
            trust_total = plugin.trust_report.total if plugin.trust_report else 0.0
            lines.append(
                f"- **{escape_markdown_text(plugin.plugin_name or plugin.plugin_dir)}**: "
                f"{plugin.score}/100 ({plugin.grade}), trust {trust_total}/100"
            )
        if result.skipped_targets:
            lines += ["", "## Skipped Marketplace Entries", ""]
            for skipped in result.skipped_targets:
                source_path = f" (`{escape_markdown_text(skipped.source_path)}`)" if skipped.source_path else ""
                lines.append(
                    f"- **{escape_markdown_text(skipped.name)}**{source_path}: {escape_markdown_text(skipped.reason)}"
                )

    lines += ["", "## Categories", ""]
    for category in result.categories:
        category_score = sum(check.points for check in category.checks)
        category_max = sum(check.max_points for check in category.checks)
        lines.append(f"- **{escape_markdown_text(category.name)}**: {category_score}/{category_max}")

    top_findings = _sorted_findings(result.findings)[:10]
    lines += ["", "## Top Findings", ""]
    if not top_findings:
        lines.append("- No findings detected.")
    else:
        for finding in top_findings:
            location = finding.file_path
            if location and finding.line_number and finding.line_number > 0:
                location = f"{location}:{finding.line_number}"
            path = f" (`{escape_markdown_text(location)}`)" if location else ""
            lines.append(f"- **{finding.severity.value.upper()}** {escape_markdown_text(finding.title)}{path}")
            lines.append(f"  - {escape_markdown_text(_finding_summary(finding))}")
            if finding.remediation:
                lines.append(f"  - Remediation: {escape_markdown_text(finding.remediation)}")
            explanation = _finding_explanation(finding, surface=result.scope)
            lines.append(f"  - Safe example: {escape_markdown_text(str(explanation['safeExample']))}")
            lines.append(f"  - Avoid: {escape_markdown_text(str(explanation['dangerousExample']))}")
            lines.append(f"  - Rule: `{escape_markdown_text(str(explanation['stableId']))}`")
            lines.append(f"  - Confidence: `{escape_markdown_text(str(explanation['confidence']))}`")
            lines.append(f"  - [Rule guidance]({explanation['docsUrl']})")
        lines += ["", _RERUN_GUIDANCE]

    if result.trust_report and result.trust_report.domains:
        lines += ["", "## Trust Provenance", ""]
        for domain in result.trust_report.domains:
            lines.append(
                f"- **{escape_markdown_text(domain.label)}** ({escape_markdown_text(domain.spec_id)}): "
                f"{domain.score}/100"
            )
            for adapter in domain.adapters:
                lines.append(
                    f"  - {escape_markdown_text(adapter.label)}: {adapter.score}/100 (weight {adapter.weight})"
                )

    lines += ["", "## Integration Status", ""]
    for integration in result.integrations:
        lines.append(
            f"- **{escape_markdown_text(integration.name)}**: `{escape_markdown_text(integration.status)}` - "
            f"{escape_markdown_text(integration.message)}"
        )

    guard_coverage = resolve_coverage_presentation(result, coverage_presentation)
    if guard_coverage is not None:
        lines += ["", *guard_coverage.markdown]

    lines.extend(contributor_review_lines(result.findings))
    return "\n".join(lines)


def _legacy_sarif_rows(
    findings: tuple[Finding, ...],
) -> tuple[list[tuple[int, int, int, int]], set[int]]:
    orders = sorted(
        range(len(findings)),
        key=lambda i: SEVERITY_ORDER[findings[i].severity],
        reverse=True,
    )
    rows = []
    rules = set()
    seen = set()
    for ordinal in orders:
        finding = findings[ordinal]
        rank = SEVERITY_ORDER[finding.severity]
        level = 2 if rank >= SEVERITY_ORDER[Severity.HIGH] else int(rank >= SEVERITY_ORDER[Severity.MEDIUM])
        location = 1 + int(bool(finding.line_number)) if finding.file_path else 0
        rows.append((ordinal, level, int(finding.source.startswith("cisco-")), location))
        if finding.rule_id not in seen:
            seen.add(finding.rule_id)
            rules.add(ordinal)
    return rows, rules


def format_sarif(result: ScanResult) -> str:
    """Render a scan result as SARIF 2.1.0 JSON."""

    projection = project_sarif(result.findings)
    rows = _legacy_sarif_rows(result.findings) if projection is None else projection
    ordered, rule_ordinals = rows
    rules_with_gaps = {finding.rule_id for finding in result.findings if finding.review_gap is not None}
    rules = []
    for ordinal, _, precision, _ in ordered:
        if ordinal not in rule_ordinals:
            continue
        finding = result.findings[ordinal]
        has_gap = finding.rule_id in rules_with_gaps
        review_title = (
            "Review credential handling"
            if finding.rule_id == "CISCO-MCP-CREDENTIAL-HARVESTING"
            else "Review child process arguments"
        )
        confidence = "low" if has_gap else ("high", "medium")[precision]
        docs_url = get_rule_docs_url(finding.rule_id)
        generic_help = "See each result for the review reason and next step."
        help_lines = [generic_help if has_gap else finding.remediation or "Review and remediate this finding."]
        explanation = _finding_explanation(finding, surface=result.scope)
        help_lines.extend((f"Safe example: {explanation['safeExample']}", f"Avoid: {explanation['dangerousExample']}"))
        help_lines.append(_RERUN_GUIDANCE)
        rules.append(
            {
                "id": finding.rule_id,
                "name": finding.rule_id if has_gap else finding.title,
                "shortDescription": {"text": review_title if has_gap else finding.title},
                "fullDescription": {"text": generic_help if has_gap else finding.description},
                "helpUri": docs_url,
                "help": {"text": "\n\n".join(help_lines)},
                "properties": {
                    "tags": [finding.category, finding.source],
                    "precision": confidence,
                    "problem.severity": finding.severity.value,
                    "docsUrl": docs_url,
                    "confidence": confidence,
                },
            }
        )
    results = []
    for ordinal, level, precision, location_kind in ordered:
        finding = result.findings[ordinal]
        confidence = "low" if finding.review_gap is not None else ("high", "medium")[precision]
        docs_url = get_rule_docs_url(finding.rule_id)
        summary = _finding_summary(finding)
        if finding.review_gap is not None and finding.remediation:
            summary = f"{summary} {finding.remediation}"

        result_entry: dict[str, object] = {
            "ruleId": finding.rule_id,
            "level": ("note", "warning", "error")[level],
            "message": {"text": summary},
            "properties": {
                "severity": finding.severity.value,
                "category": finding.category,
                "source": finding.source,
                "surface": result.scope,
                "docsUrl": docs_url,
                "confidence": confidence,
                **({"reviewGap": finding.review_gap.value} if finding.review_gap is not None else {}),
            },
        }
        if location_kind:
            physical_location: dict[str, object] = {
                "artifactLocation": {"uri": finding.file_path},
            }
            if location_kind == 2:
                physical_location["region"] = {"startLine": finding.line_number}
            location: dict[str, object] = {"physicalLocation": physical_location}
            result_entry["locations"] = [location]
        results.append(result_entry)

    payload: dict[str, object] = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "plugin-scanner",
                        "informationUri": "https://github.com/hashgraph-online/hol-guard",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)

"""Shared finding and trust report presentation."""

from __future__ import annotations

from collections.abc import Mapping

from .models import SEVERITY_ORDER, Finding, ScanResult
from .rules import get_rule_docs_url, get_rule_spec
from .rules.analyzer_guidance import ANALYZER_GUIDANCE
from .rules.native_guidance import PublicGuidance
from .rules.package_guidance import PACKAGE_GUIDANCE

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


def _finding_explanation(
    finding: Finding, *, surface: str, guidance: Mapping[str, PublicGuidance] | None = None
) -> dict[str, object]:
    """Attach stable, public remediation context to every serialized finding."""

    selected = guidance.get(finding.rule_id) if guidance is not None else None
    spec = get_rule_spec(finding.rule_id) if selected is None else None
    guide = (
        (spec or PACKAGE_GUIDANCE.get(finding.rule_id) or ANALYZER_GUIDANCE.get(finding.rule_id))
        if selected is None
        else None
    )
    docs_url = selected.docs if selected is not None else get_rule_docs_url(finding.rule_id)
    confidence = "medium" if finding.source.startswith("cisco-") else "high"
    if finding.review_gap is not None:
        confidence = "low"
    location: dict[str, object] = {}
    if finding.file_path:
        location["filePath"] = finding.file_path
    if finding.line_number:
        location["lineNumber"] = finding.line_number
    if selected is not None:
        safe_example, dangerous_example = selected.safe, selected.dangerous
    elif guide is not None:
        safe_example, dangerous_example = guide.safe_example, guide.dangerous_example
    else:
        safe_example = (
            f"Use a documented safe configuration that avoids {finding.title.lower()}, then rerun the scanner."
        )
        dangerous_example = f"Ship with {finding.title.lower()} present or enabled without reviewing its impact."
    return {
        "stableId": finding.rule_id,
        "confidence": confidence,
        "surface": surface,
        "evidenceLocation": location,
        "summary": _finding_summary(finding),
        "safeExample": safe_example,
        "dangerousExample": dangerous_example,
        "docsUrl": docs_url,
        "fixable": selected.fixable if selected is not None else bool(spec and spec.fixable),
    }


def _finding_payload(
    finding: Finding, *, surface: str, include_category: bool, guidance: Mapping[str, PublicGuidance] | None = None
) -> dict[str, object]:
    payload: dict[str, object] = {
        "ruleId": finding.rule_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "description": finding.description,
        "remediation": f"{finding.remediation or 'Review the finding and its safe example.'} {_RERUN_GUIDANCE}",
        "filePath": finding.file_path,
        "lineNumber": finding.line_number,
        "source": finding.source,
        "explanation": _finding_explanation(finding, surface=surface, guidance=guidance),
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

"""Validate Cisco MCP subprocess reports and normalize findings."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, FindingReviewGap, Severity, severity_from_value
from ..rules.analyzer_guidance import ANALYZER_GUIDANCE
from .cisco_skill_scanner import CiscoIntegrationStatus

ADDITIONAL_MATCH = (
    "This line writes JSON to a new local file. The credential rule still matched after excluding this write. "
    "The scanner could not trace a credential to a destination."
)

LOCAL_EXPORT = (
    "This line writes JSON to a new local file. Check the input data and who can read the export. "
    "The write alone does not show a credential read."
)

CREDENTIAL_LINE = (
    "This line alone triggered the credential rule. Filename checks and serialization can also match. "
    "Check which values are read and where they go before concluding that a credential was exposed."
)

PROCESS_REVIEW = {
    "CISCO-MCP-SCRIPT-INJECTION": "Review the program launches and timer callbacks. This syntax also matches scripts.",
    "CISCO-MCP-SYSTEM-MANIPULATION": "Review the child environment and executable search path.",
    "CISCO-MCP-CREDENTIAL-HARVESTING": (
        "Review local credential handling, filename filters and inherited environment variables. "
        "This match does not establish credential theft."
    ),
}

# Public identifiers from the pinned Cisco MCP Scanner rule catalog and threat mappings.
# A remote response can contain values outside these vocabularies.
_CISCO_MCP_RULE_NAMES = {
    "yara": frozenset(
        {
            "coercive_injection",
            "command_injection",
            "code_execution",
            "credential_harvesting",
            "data_exfiltration",
            "prompt_injection",
            "script_injection",
            "sql_injection",
            "system_manipulation",
            "tool_poisoning",
        }
    ),
    "llm": frozenset({"DATA EXFILTRATION", "PROMPT INJECTION", "TOOL POISONING", "TOOL SHADOWING"}),
    "api": frozenset(
        {
            "CODE_DETECTION",
            "HARASSMENT",
            "HATE_SPEECH",
            "PROFANITY",
            "PROMPT_INJECTION",
            "SECURITY_VIOLATION",
            "SEXUAL_CONTENT_AND_EXPLOITATION",
            "SOCIAL_DIVISION_AND_POLARIZATION",
            "VIOLENCE_AND_PUBLIC_SAFETY_THREATS",
        }
    ),
}


@dataclass(frozen=True, slots=True)
class CiscoMcpScanSummary:
    """Normalized summary from a Cisco MCP scan run."""

    status: CiscoIntegrationStatus
    message: str
    findings: tuple[Finding, ...]
    targets_scanned: int
    analyzers_used: tuple[str, ...]
    total_findings: int
    findings_by_severity: dict[str, int]
    scan_mode: str = "static"
    analyzer_gaps: tuple[str, ...] = ()
    skipped_inputs: bool = False


def _empty_counts() -> dict[str, int]:
    return {severity.value: 0 for severity in Severity}


def _build_summary(
    *,
    status: CiscoIntegrationStatus,
    message: str,
    findings: tuple[Finding, ...] = (),
    targets_scanned: int = 0,
    analyzers_used: tuple[str, ...] = (),
    analyzer_gaps: tuple[str, ...] = (),
    skipped_inputs: bool = False,
) -> CiscoMcpScanSummary:
    counts = _empty_counts()
    for finding in findings:
        counts[finding.severity.value] += 1
    return CiscoMcpScanSummary(
        status=status,
        message=message,
        findings=findings,
        targets_scanned=targets_scanned,
        analyzers_used=analyzers_used,
        total_findings=len(findings),
        findings_by_severity=counts,
        analyzer_gaps=analyzer_gaps,
        skipped_inputs=skipped_inputs,
    )


def _summary_payload(summary: CiscoMcpScanSummary) -> dict[str, object]:
    return {
        "status": summary.status.value,
        "message": summary.message,
        "targets_scanned": summary.targets_scanned,
        "skipped_inputs": summary.skipped_inputs,
        "analyzers_used": list(summary.analyzers_used),
        "analyzer_gaps": list(summary.analyzer_gaps),
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "category": finding.category,
                "title": finding.title,
                "description": finding.description,
                "remediation": finding.remediation,
                "file_path": finding.file_path,
                "line_number": finding.line_number,
                "source": finding.source,
            }
            for finding in summary.findings
        ],
    }


def _summary_from_payload(payload: object) -> CiscoMcpScanSummary:
    if not isinstance(payload, dict):
        raise ValueError("Cisco MCP scanner returned an invalid result")
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Cisco MCP scanner result omitted findings")
    findings: list[Finding] = []
    malformed = False
    for item in raw_findings:
        if not isinstance(item, dict):
            malformed = True
            continue
        severity = item.get("severity")
        if not isinstance(severity, str) or severity.strip().lower() not in _empty_counts():
            malformed = True
            continue
        line_number = item.get("line_number")
        rule = item.get("rule_id")
        if not isinstance(rule, str) or not rule.startswith("CISCO-MCP-") or rule not in ANALYZER_GUIDANCE:
            rule = "CISCO-MCP-SCANNER"
        description = ANALYZER_GUIDANCE[rule].summary
        unresolved_export = False
        if rule in PROCESS_REVIEW and severity.lower() == "medium" and item.get("description") == PROCESS_REVIEW[rule]:
            description = PROCESS_REVIEW[rule]
        if rule == "CISCO-MCP-CREDENTIAL-HARVESTING" and type(line_number) is int and line_number > 0:
            if severity.lower() == "high" and item.get("description") == CREDENTIAL_LINE:
                description = CREDENTIAL_LINE
            if severity.lower() == "high" and item.get("description") == ADDITIONAL_MATCH:
                description = ADDITIONAL_MATCH
                unresolved_export = isinstance(item.get("file_path"), str) and bool(item["file_path"])
            if severity.lower() == "medium" and item.get("description") == LOCAL_EXPORT:
                description = LOCAL_EXPORT
        findings.append(
            Finding(
                rule_id=rule,
                severity=severity_from_value(severity),
                category="security",
                title="Cisco MCP Scanner finding",
                description=description,
                remediation=(
                    "Check which values reach the JSON file and who can read it. "
                    "Trace any sensitive values passed to child processes or sent over the network."
                    if unresolved_export
                    else ANALYZER_GUIDANCE[rule].remediation
                ),
                review_gap=FindingReviewGap.CREDENTIAL_DESTINATION if unresolved_export else None,
                file_path=str(item["file_path"]) if item.get("file_path") is not None else None,
                line_number=line_number if type(line_number) is int and line_number > 0 else None,
                source="cisco-mcp-scanner",
            )
        )
    try:
        status = CiscoIntegrationStatus(str(payload.get("status")))
    except ValueError:
        status = CiscoIntegrationStatus.FAILED
        malformed = True
    analyzers = payload.get("analyzers_used")
    analyzer_gaps = payload.get("analyzer_gaps")
    targets = payload.get("targets_scanned")
    if type(targets) is not int or targets < 0:
        targets = 0
        malformed = True
    if not isinstance(analyzers, list) or not all(isinstance(name, str) and name.strip() for name in analyzers):
        analyzers = []
        malformed = True
    if not isinstance(analyzer_gaps, list) or not all(isinstance(name, str) and name.strip() for name in analyzer_gaps):
        analyzer_gaps = []
        malformed = True
    if status == CiscoIntegrationStatus.ENABLED and (not targets or not analyzers):
        malformed = True
    if type(payload.get("skipped_inputs")) is not bool or (findings and status != CiscoIntegrationStatus.ENABLED):
        malformed = True
    return _build_summary(
        status=status,
        message="Cisco MCP scanner returned incomplete coverage." if malformed else str(payload.get("message") or ""),
        findings=tuple(findings),
        targets_scanned=targets,
        skipped_inputs=payload.get("skipped_inputs") is True,
        analyzers_used=tuple(analyzers),
        analyzer_gaps=(*analyzer_gaps, "invalid-report") if malformed else tuple(analyzer_gaps),
    )


def _relative_path(plugin_dir: Path, file_path: Path) -> str:
    try:
        return file_path.resolve().relative_to(plugin_dir.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _extract_rule_id(details: object, analyzer: str) -> str:
    if not isinstance(details, dict) or analyzer not in _CISCO_MCP_RULE_NAMES:
        return "CISCO-MCP-SCANNER"
    if analyzer == "yara":
        raw_response = details.get("raw_response")
        candidate = raw_response.get("rule") if isinstance(raw_response, dict) else None
    else:
        candidate = details.get("threat_type")
    if isinstance(candidate, str) and candidate in _CISCO_MCP_RULE_NAMES[analyzer]:
        return "CISCO-MCP-" + candidate.upper().replace("_", "-").replace(" ", "-")
    return "CISCO-MCP-SCANNER"


def _normalize_finding(plugin_dir: Path, file_path: Path, finding: object, *, analyzer: str) -> Finding:
    details = getattr(finding, "details", {})
    # Analyzer prose can quote the scanned configuration.
    rule_id = _extract_rule_id(details, analyzer)
    return Finding(
        rule_id=rule_id,
        remediation=ANALYZER_GUIDANCE[rule_id].remediation,
        severity=severity_from_value(str(getattr(finding, "severity", "info") or "info")),
        category="security",
        title="Cisco MCP Scanner finding",
        description=ANALYZER_GUIDANCE[rule_id].summary,
        file_path=_relative_path(plugin_dir, file_path),
        source="cisco-mcp-scanner",
    )

"""Compatibility presentation for scanner wheels without native summaries."""

from __future__ import annotations

from .checks.mcp_security import McpSecurityContext
from .checks.skill_security import SkillSecurityContext
from .integrations.cisco_skill_scanner import CiscoIntegrationStatus
from .models import IntegrationResult


def build_skill_integration_results(
    skill_security_context: SkillSecurityContext,
    package_label: str = "",
) -> tuple[IntegrationResult, ...]:
    integration_name = "cisco-skill-scanner" if not package_label else f"cisco-skill-scanner[{package_label}]"
    if skill_security_context.skip_message:
        metadata = (
            {"applicability": "not_applicable"}
            if skill_security_context.skip_message.startswith("No skills declared")
            else {}
        )
        return (
            IntegrationResult(
                name=integration_name,
                status=CiscoIntegrationStatus.SKIPPED,
                message=skill_security_context.skip_message,
                metadata=metadata,
            ),
        )

    summary = skill_security_context.summary
    if summary is None:
        return (
            IntegrationResult(
                name=integration_name,
                status=CiscoIntegrationStatus.SKIPPED,
                message="Cisco scan context unavailable.",
            ),
        )

    metadata = {"policy": summary.policy_name}
    if summary.status == CiscoIntegrationStatus.ENABLED:
        if summary.skills_skipped:
            metadata["input_coverage"] = "skipped"
        elif summary.skills_scanned <= 0:
            metadata["input_coverage"] = "incomplete"
    if summary.analyzers_used:
        metadata["analyzers"] = ",".join(summary.analyzers_used)
    if summary.analyzer_gaps:
        metadata["analyzer_gaps"] = ",".join(summary.analyzer_gaps)
    return (
        IntegrationResult(
            name=integration_name,
            status=summary.status,
            message=summary.message,
            findings_count=summary.total_findings,
            metadata=metadata,
        ),
    )


def build_mcp_integration_results(
    mcp_security_context: McpSecurityContext,
    package_label: str = "",
) -> tuple[IntegrationResult, ...]:
    integration_name = "cisco-mcp-scanner" if not package_label else f"cisco-mcp-scanner[{package_label}]"
    if mcp_security_context.skip_message:
        metadata = (
            {"applicability": "not_applicable"} if not getattr(mcp_security_context, "target_present", True) else {}
        )
        return (
            IntegrationResult(
                name=integration_name,
                status=CiscoIntegrationStatus.SKIPPED,
                message=mcp_security_context.skip_message,
                metadata=metadata,
            ),
        )

    summary = mcp_security_context.summary
    if summary is None:
        return (
            IntegrationResult(
                name=integration_name,
                status=CiscoIntegrationStatus.SKIPPED,
                message="Cisco MCP scan context unavailable.",
            ),
        )

    metadata = {
        "scan_mode": summary.scan_mode,
        "targets_scanned": str(summary.targets_scanned),
    }
    if summary.skipped_inputs:
        metadata["input_coverage"] = "skipped"
    if summary.analyzers_used:
        metadata["analyzers"] = ",".join(summary.analyzers_used)
    if summary.analyzer_gaps:
        metadata["analyzer_gaps"] = ",".join(summary.analyzer_gaps)
    return (
        IntegrationResult(
            name=integration_name,
            status=summary.status,
            message=summary.message,
            findings_count=summary.total_findings,
            metadata=metadata,
        ),
    )

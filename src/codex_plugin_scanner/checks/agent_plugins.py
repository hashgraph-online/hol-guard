"""Portable plugin conformance checks backed by the Plugin Kit."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import CheckResult, Finding, IntegrationResult, Severity

_CHECK_NAME = "Agent Plugins 1.0 conformance"
_ANALYZER = "agent-plugins-conformance"
_DIAGNOSTIC_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}")
_SPEC_SECTION = re.compile(r"[0-9]+(?:\.[0-9]+)*")


def check_agent_plugins(root: Path, package_index: int) -> tuple[CheckResult, IntegrationResult]:
    from ..guard.plugin_kit.cli import AGENT_PLUGINS_SPEC, PluginKitNativeError, kit_request

    try:
        report = kit_request({"command": "conformance", "root": str(root), "spec": AGENT_PLUGINS_SPEC})
    except PluginKitNativeError:
        report = {}

    integration_name = f"{_ANALYZER}:{package_index}"
    passed = report.get("passed")
    diagnostics = report.get("diagnostics")
    if not isinstance(passed, bool) or not isinstance(diagnostics, list):
        message = "The portable plugin conformance validator did not return a result."
        return (
            CheckResult(name=_CHECK_NAME, passed=False, points=0, max_points=0, message=message, completed=False),
            IntegrationResult(name=integration_name, status="unavailable", message=message),
        )

    findings: list[Finding] = []
    for diagnostic in diagnostics:
        if not isinstance(diagnostic, dict):
            continue
        code = diagnostic.get("code")
        if not isinstance(code, str) or not _DIAGNOSTIC_CODE.fullmatch(code):
            continue
        section = diagnostic.get("section")
        path = diagnostic.get("path")
        findings.append(
            Finding(
                rule_id=f"AGENT_PLUGINS_{code.upper()}",
                severity=Severity.LOW if diagnostic.get("level") == "error" else Severity.INFO,
                category="compatibility",
                title=f"Portable plugin: {code.replace('_', ' ')}",
                description=(
                    f"Review section {section} of the Agent Plugins specification."
                    if isinstance(section, str) and _SPEC_SECTION.fullmatch(section)
                    else "Review the matching requirement in the Agent Plugins specification."
                ),
                remediation=(
                    "From the affected package directory, run hol-guard plugin check --spec agent-plugins-1.0."
                ),
                file_path=path if isinstance(path, str) and path in {"plugin.json", "mcp.json"} else None,
                source=_ANALYZER,
            )
        )
    message = "Portable plugin conforms to Agent Plugins 1.0." if passed else "Portable plugin has conformance errors."
    return (
        CheckResult(name=_CHECK_NAME, passed=passed, points=0, max_points=0, message=message, findings=tuple(findings)),
        IntegrationResult(
            name=integration_name,
            status="completed",
            message=message,
            findings_count=len(findings),
            metadata={"spec": AGENT_PLUGINS_SPEC, "conformant": str(passed).lower()},
        ),
    )

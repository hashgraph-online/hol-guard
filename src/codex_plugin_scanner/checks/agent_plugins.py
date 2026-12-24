"""Portable plugin conformance checks backed by the Plugin Kit."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import CheckResult, Finding, IntegrationResult, Severity

_CHECK_NAME = "Agent Plugins 1.0 conformance"
_ANALYZER = "agent-plugins-conformance"
_DIAGNOSTIC_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}")
_SPEC_SECTION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_UNSUPPORTED_VERSION = "spec_version_unsupported"


def report_openai_settings_gaps(
    unchecked_hooks: int, unchecked_settings: tuple[str, ...], package_index: int, manifest_path: str | None
) -> tuple[CheckResult, IntegrationResult]:
    unchecked = list(unchecked_settings)
    if unchecked_hooks:
        unchecked.append(f"{unchecked_hooks} hook source(s)")
    message = f"Could not inspect declared OpenAI settings: {', '.join(unchecked)}."
    finding = Finding(
        rule_id="AGENT_PLUGIN_OPENAI_SETTINGS_UNCHECKED",
        severity=Severity.INFO,
        category="compatibility",
        title="OpenAI plugin settings incompletely inspected",
        description=message,
        remediation="Check that the declared settings identify valid, readable resources inside the plugin root.",
        source="agent-plugin-openai-settings",
        file_path=manifest_path,
    )
    return (
        CheckResult(
            name="OpenAI plugin settings declarations",
            passed=False,
            points=0,
            max_points=0,
            message=message,
            findings=(finding,),
            completed=False,
        ),
        IntegrationResult(
            name=f"agent-plugin-openai-settings:{package_index}",
            status="partial",
            message=message,
            findings_count=1,
        ),
    )


def _diagnostic_location(path: object) -> str | None:
    """Keep the component location without publishing server selectors or skill names."""
    if not isinstance(path, str):
        return None
    if path in {"plugin.json", "mcp.json", "skills"}:
        return path
    if path.startswith("mcp.json#/mcpServers/"):
        return "mcp.json"
    if path.startswith("skills/") and path.endswith("/SKILL.md"):
        return "skills"
    return None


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
    errors = 0
    unsupported_version = False
    for diagnostic in diagnostics:
        if not isinstance(diagnostic, dict):
            continue
        code = diagnostic.get("code")
        level = diagnostic.get("level")
        if not isinstance(code, str) or not _DIAGNOSTIC_CODE.fullmatch(code) or level not in ("error", "warning"):
            continue
        errors += int(level == "error")
        unsupported_version |= code == _UNSUPPORTED_VERSION
        section = diagnostic.get("section")
        path = diagnostic.get("path")
        description = "Review the matching requirement in the Agent Plugins specification."
        remediation = "From the affected package directory, run hol-guard plugin check --spec agent-plugins-1.0."
        if code == _UNSUPPORTED_VERSION:
            description = "This scanner can validate Agent Plugins 1.0 only."
            remediation = "Use a scanner that supports the specification declared in plugin.json."
        elif isinstance(section, str) and _SPEC_SECTION.fullmatch(section):
            description = f"Review section {section} of the Agent Plugins specification."
        findings.append(
            Finding(
                rule_id=f"AGENT_PLUGINS_{code.upper()}",
                severity=Severity.LOW if level == "error" else Severity.INFO,
                category="compatibility",
                title=f"Portable plugin: {code.replace('_', ' ')}",
                description=description,
                remediation=remediation,
                file_path=_diagnostic_location(path),
                source=_ANALYZER,
            )
        )
    # The scanner requests non-strict validation. Warnings alone do not fail it.
    complete = len(findings) == len(diagnostics) and passed == (errors == 0)
    if "summary" in report:
        summary = report["summary"]
        complete = (
            complete
            and isinstance(summary, dict)
            and type(summary.get("errors")) is int
            and type(summary.get("warnings")) is int
            and summary["errors"] == errors
            and summary["warnings"] == len(findings) - errors
        )
    metadata = {"spec": AGENT_PLUGINS_SPEC}
    if unsupported_version:
        complete = False
        message = "Portable plugin conformance is unchecked for the declared Agent Plugins version."
    elif complete:
        metadata["conformant"] = str(passed).lower()
        message = (
            "Portable plugin conforms to Agent Plugins 1.0." if passed else "Portable plugin has conformance errors."
        )
    else:
        message = "Portable plugin validation returned inconsistent diagnostics. Rerun the compatibility check."
    return (
        CheckResult(
            name=_CHECK_NAME,
            passed=complete and passed,
            points=0,
            max_points=0,
            message=message,
            findings=tuple(findings),
            completed=complete,
        ),
        IntegrationResult(
            name=integration_name,
            status="completed" if complete else "partial",
            message=message,
            findings_count=len(findings),
            metadata=metadata,
        ),
    )

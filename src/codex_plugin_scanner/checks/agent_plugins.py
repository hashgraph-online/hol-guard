"""Portable plugin conformance checks backed by the Plugin Kit."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import CheckResult, Finding, IntegrationResult, Severity

_ANALYZER = "agent-plugins-conformance"
PORTABLE_1_1_SCHEMA = "https://agent-plugins.org/schemas/1.1.0/plugin.schema.json"
_DIAGNOSTIC_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}")
_SPEC_SECTION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_UNSUPPORTED_VERSION = "spec_version_unsupported"
_HOOK_INPUTS = {
    "SessionStart": (),
    "UserPromptSubmit": ("user_prompt",),
    "PreToolUse": ("tool_input",),
    "PostToolUse": ("tool_input", "tool_result"),
    "Stop": ("continuation_state",),
}
_EXECUTION_KINDS = ("bundled", "host")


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
    if path in {"plugin.json", "mcp.json", "hooks.json", "skills"}:
        return path
    if path.startswith("hooks.json#/hooks/"):
        return "hooks.json"
    if path.startswith("mcp.json#/mcpServers/"):
        return "mcp.json"
    if path.startswith("skills/") and path.endswith("/SKILL.md"):
        return "skills"
    return None


def _hook_execution_metadata(components: object) -> dict[str, str] | None:
    if not isinstance(components, dict):
        return None
    hooks = components.get("hooks")
    execution = components.get("hook_execution")
    if not isinstance(hooks, dict) or not isinstance(execution, dict) or hooks.keys() != execution.keys():
        return None
    if not hooks.keys() <= _HOOK_INPUTS.keys():
        return None

    metadata: dict[str, str] = {}
    total = 0
    for event, count in hooks.items():
        modes = execution[event]
        if type(count) is not int or count <= 0 or not isinstance(modes, dict) or modes.keys() != set(_EXECUTION_KINDS):
            return None
        if any(type(value) is not int or value < 0 for value in modes.values()) or sum(modes.values()) != count:
            return None
        total += count
        for mode in _EXECUTION_KINDS:
            if modes[mode]:
                metadata[f"portable_hook_{mode}:{event}"] = str(modes[mode])
    metadata["valid_hook_handlers"] = str(total)
    return metadata


def portable_hook_capabilities(metadata: dict[str, str]) -> tuple[str, ...]:
    """Project spec-defined execution and input categories, without publishing handler data."""
    execution = [
        (event, mode)
        for event in _HOOK_INPUTS
        for mode in _EXECUTION_KINDS
        if f"portable_hook_{mode}:{event}" in metadata
    ]
    if not execution:
        return ()
    events = dict.fromkeys(event for event, _ in execution)
    inputs = {"session_context", *(value for event in events for value in _HOOK_INPUTS[event])}
    return (
        "capability:portable_hook_execution",
        "capability:portable_hook_input",
        *(f"hooks:{event}" for event in events),
        *(f"portable_hook_execution:{event}/{mode}" for event, mode in execution),
        *(f"portable_hook_input:{value}" for value in sorted(inputs)),
    )


def check_agent_plugins(root: Path, package_index: int, schema: object) -> tuple[CheckResult, IntegrationResult]:
    from ..guard.plugin_kit.cli import (
        AGENT_PLUGINS_SPEC,
        AGENT_PLUGINS_SPEC_1_1,
        PluginKitNativeError,
        kit_request,
    )

    is_1_1 = schema == PORTABLE_1_1_SCHEMA
    spec = AGENT_PLUGINS_SPEC_1_1 if is_1_1 else AGENT_PLUGINS_SPEC
    version = "1.1" if is_1_1 else "1.0"
    check_name = f"Agent Plugins {version} conformance"
    metadata = {"spec": spec}

    try:
        report = kit_request({"command": "conformance", "root": str(root), "spec": spec})
    except PluginKitNativeError:
        report = {}

    integration_name = f"{_ANALYZER}:{package_index}"
    passed = report.get("passed")
    diagnostics = report.get("diagnostics")
    if not isinstance(passed, bool) or not isinstance(diagnostics, list) or (is_1_1 and report.get("spec") != spec):
        message = "The portable plugin conformance validator did not return a result."
        return (
            CheckResult(name=check_name, passed=False, points=0, max_points=0, message=message, completed=False),
            IntegrationResult(name=integration_name, status="unavailable", message=message, metadata=metadata),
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
        remediation = f"From the affected package directory, run hol-guard plugin check --spec {spec}."
        if code == _UNSUPPORTED_VERSION:
            description = "The declared Agent Plugins version is outside this scanner's supported package formats."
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
    if is_1_1:
        hook_metadata = _hook_execution_metadata(report.get("components"))
        if hook_metadata is None:
            complete = False
        elif complete:
            metadata.update(hook_metadata)
    if unsupported_version:
        complete = False
        metadata = {"spec": "unsupported"}
        message = "Portable plugin conformance is unchecked for the declared Agent Plugins version."
    elif complete:
        metadata["conformant"] = str(passed).lower()
        message = (
            f"Portable plugin passes the Agent Plugins {version} package checks."
            if passed
            else "Portable plugin has conformance errors."
        )
    else:
        message = "Portable plugin validation returned inconsistent diagnostics. Rerun the compatibility check."
    return (
        CheckResult(
            name=check_name,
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


def report_portable_hook_coverage_gap(package_index: int) -> tuple[CheckResult, IntegrationResult]:
    message = "Portable hook configuration is present. Handler behavior requires a separate security check."
    finding = Finding(
        rule_id="AGENT_PLUGINS_PORTABLE_HOOK_SECURITY_UNCHECKED",
        severity=Severity.INFO,
        category="security",
        title="Portable hook behavior unchecked",
        description=message,
        remediation="Review each handler, its permissions, and the data it receives from the host.",
        source="agent-plugins-hook-security",
        file_path="hooks.json",
    )
    return (
        CheckResult(
            name="Portable hook security",
            passed=False,
            points=0,
            max_points=0,
            message=message,
            findings=(finding,),
            completed=False,
        ),
        IntegrationResult(
            name=f"agent-plugins-hook-security:{package_index}",
            status="partial",
            message=message,
            findings_count=1,
        ),
    )

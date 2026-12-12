"""Keep external analyzer prose out of shared scan reports."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.action_scan_reports import render_action_scan_output
from codex_plugin_scanner.integrations.cisco_mcp_scanner import _normalize_finding
from codex_plugin_scanner.integrations.cisco_skill_scanner import _to_local_finding
from codex_plugin_scanner.models import CategoryResult, CheckResult, ScanResult, Severity


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_external_finding_prose_does_not_reach_action_reports(tmp_path: Path, output_format: str) -> None:
    marker = "SyntheticReportPrivacyMarker"
    mcp_finding = _normalize_finding(
        tmp_path,
        tmp_path / "mcp.json",
        SimpleNamespace(summary=marker, details={"evidence": marker}, threat_category="example", severity="low"),
    )
    skill_finding = _to_local_finding(
        tmp_path,
        {"skill_path": str(tmp_path / "skills" / "demo")},
        {
            "rule_id": "EXAMPLE-SKILL-RULE",
            "title": marker,
            "description": marker,
            "remediation": marker,
            "file_path": "SKILL.md",
            "line_number": 4,
            "severity": "low",
        },
    )
    assert mcp_finding.rule_id == "CISCO-MCP-EXAMPLE"
    assert mcp_finding.file_path == "mcp.json"
    assert skill_finding.rule_id == "EXAMPLE-SKILL-RULE"
    assert skill_finding.line_number == 4
    assert skill_finding.severity is mcp_finding.severity is Severity.LOW
    findings = (mcp_finding, skill_finding)
    result = ScanResult(
        90,
        "A",
        (CategoryResult("Security", (CheckResult("Analyzer findings", False, 0, 5, "Review findings", findings),)),),
        "2026-12-12T00:00:00Z",
        str(tmp_path),
        findings=findings,
    )
    output = render_action_scan_output(
        result, output_format=output_format, profile="default", policy_pass=True, raw_score=90
    )
    assert marker not in output
    assert "mcp.json" in output
    assert "SKILL.md" in output

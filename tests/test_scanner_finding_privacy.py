"""Keep external analyzer prose out of shared scan reports."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.action_scan_reports import render_action_scan_output
from codex_plugin_scanner.github_reporting import build_scan_quality_signals
from codex_plugin_scanner.integrations.cisco_mcp_scanner import _CISCO_MCP_RULE_NAMES, _normalize_finding
from codex_plugin_scanner.integrations.cisco_skill_rule_ids import CISCO_SKILL_RULE_IDS
from codex_plugin_scanner.integrations.cisco_skill_scanner import _to_local_finding
from codex_plugin_scanner.models import CategoryResult, CheckResult, ScanResult, Severity
from codex_plugin_scanner.rules.analyzer_guidance import ANALYZER_GUIDANCE


def test_guidance_covers_only_public_analyzer_ids_and_known_fallbacks(tmp_path: Path) -> None:
    expected = set(CISCO_SKILL_RULE_IDS) | {"CISCO-MCP-SCANNER", "CISCO-SKILL-SCANNER"}
    for analyzer, rules in _CISCO_MCP_RULE_NAMES.items():
        for rule in rules:
            details = {"raw_response": {"rule": rule}} if analyzer == "yara" else {"threat_type": rule}
            finding = _normalize_finding(
                tmp_path, tmp_path / "mcp.json", SimpleNamespace(details=details), analyzer=analyzer
            )
            assert finding.rule_id != "CISCO-MCP-SCANNER"
            expected.add(finding.rule_id)
    assert ANALYZER_GUIDANCE.keys() == expected


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_external_finding_prose_does_not_reach_action_reports(tmp_path: Path, output_format: str) -> None:
    marker = "SyntheticReportPrivacyMarker"
    tmp_path = tmp_path.resolve()
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").touch()
    mcp_finding = _normalize_finding(
        tmp_path,
        tmp_path / "mcp.json",
        SimpleNamespace(
            summary=marker,
            details={"evidence": marker, "raw_response": {"rule": "prompt_injection"}},
            threat_category=marker,
            severity="low",
        ),
        analyzer="yara",
    )
    skill_finding = _to_local_finding(
        tmp_path,
        {"skill_path": str(skill)},
        {
            "rule_id": "MANIFEST_MISSING_LICENSE",
            "title": marker,
            "description": marker,
            "remediation": marker,
            "file_path": "SKILL.md",
            "line_number": 4,
            "severity": "low",
        },
    )
    assert mcp_finding.rule_id == "CISCO-MCP-PROMPT-INJECTION"
    assert mcp_finding.file_path == "mcp.json"
    assert skill_finding.rule_id == "MANIFEST_MISSING_LICENSE"
    assert skill_finding.file_path == "skills/demo/SKILL.md"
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
    assert build_scan_quality_signals(result).first_remediation == (
        "Remove instructions that override the user's task or conceal an action."
    )
    assert skill_finding.remediation == "Check the distribution terms with the rights holder."
    assert "mcp.json" in output
    assert "SKILL.md" in output
    assert "example text" in output
    assert "license field" in output
    assert "Check the distribution terms" in output
    assert "#analyzer-findings" in output
    for finding in findings:
        guidance = ANALYZER_GUIDANCE[finding.rule_id]
        assert guidance.summary in output
        assert guidance.dangerous_example in output


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_script_pattern_explains_both_cases_without_dismissing_risk(tmp_path: Path, output_format: str) -> None:
    rule = "YARA_script_injection_generic"
    (tmp_path / "server.py").write_text("\n" * 9 + 'app.run(transport="stdio")\n', encoding="utf-8")
    finding = _to_local_finding(
        tmp_path,
        None,
        {
            "rule_id": rule,
            "description": "SyntheticAnalyzerMarker",
            "file_path": "server.py",
            "line_number": 10,
            "severity": "high",
        },
    )
    assert finding.rule_id == rule
    assert finding.severity is Severity.HIGH
    assert finding.line_number == 10
    result = ScanResult(75, "C", (), "2026-12-12T00:00:00Z", str(tmp_path), findings=(finding,))
    output = render_action_scan_output(
        result, output_format=output_format, profile="default", policy_pass=False, raw_score=75
    )
    assert "server.py" in output
    assert "fixed stdio transport" in output
    assert "instructions supplied by an untrusted caller" in output
    assert "SyntheticAnalyzerMarker" not in output

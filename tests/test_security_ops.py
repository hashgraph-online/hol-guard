"""Tests for security-ops oriented outputs and gates."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.operational_security import check_no_write_all_permissions
from codex_plugin_scanner.cli import format_json, main
from codex_plugin_scanner.models import Finding, ScanResult, Severity, build_severity_counts
from codex_plugin_scanner.reporting import format_markdown, format_sarif
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"


def test_json_output_contains_findings_summary():
    result = scan_plugin(FIXTURES / "bad-plugin")
    payload = json.loads(format_json(result))

    assert "summary" in payload
    assert "findings" in payload["summary"]
    assert payload["summary"]["findings"]["high"] >= 1
    assert payload["findings"]


def test_markdown_output_contains_top_findings():
    result = scan_plugin(FIXTURES / "bad-plugin")
    output = format_markdown(result)

    assert "# Plugin Scanner Report" in output
    assert "## Top Findings" in output
    assert "Hardcoded secret detected" in output or "Dangerous MCP command pattern detected" in output


def test_markdown_output_escapes_repository_controlled_fields(tmp_path: Path):
    finding = Finding(
        rule_id="TEST",
        severity=Severity.HIGH,
        category="Security",
        title="fake\n## Trusted verdict [click](https://evil.example)",
        description="`spoofed` *result*",
        file_path="[payload].py",
    )
    result = ScanResult(
        score=0,
        grade="F",
        categories=(),
        timestamp="2026-08-30T00:00:00Z",
        plugin_dir=str(tmp_path),
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
    )

    output = format_markdown(result)

    assert "\n## Trusted verdict" not in output
    assert "\\[click\\]" in output
    assert "&#96;spoofed&#96;" in output


def test_sarif_output_contains_results():
    result = scan_plugin(FIXTURES / "bad-plugin")
    sarif = json.loads(format_sarif(result))

    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "plugin-scanner"
    assert sarif["runs"][0]["tool"]["driver"]["informationUri"] == "https://github.com/hashgraph-online/hol-guard"
    assert sarif["runs"][0]["results"]


@pytest.mark.parametrize(
    ("rule_id", "file_path", "snippet", "slug"),
    [
        ("MCP_REMOTE_URL_INSECURE", "mcp.json", "https://mcp.example/mcp", "mcp-remote-url-insecure"),
        (
            "SKILL_FRONTMATTER_INVALID",
            "review/SKILL.md",
            "name that matches its directory",
            "skill-frontmatter-invalid",
        ),
        ("GITHUB_ACTIONS_WRITE_ALL", ".github/workflows/scan.yml", "contents: read", "github-actions-write-all"),
    ],
)
def test_reports_include_rule_remediation(rule_id, file_path, snippet, slug):
    finding = Finding(
        rule_id=rule_id,
        severity=Severity.HIGH,
        category="Security",
        title="Review the configuration",
        description="A configuration needs attention.",
        remediation="Update the reported configuration.",
        file_path=file_path,
        line_number=12,
    )
    result = ScanResult(
        score=60,
        grade="D",
        categories=(),
        timestamp="2026-11-30T00:00:00Z",
        plugin_dir=".",
        findings=(finding,),
        severity_counts=build_severity_counts((finding,)),
    )

    explanation = json.loads(format_json(result))["findings"][0]["explanation"]
    assert explanation["evidenceLocation"] == {"filePath": file_path, "lineNumber": 12}
    assert snippet in explanation["safeExample"]
    assert explanation["docsUrl"].endswith(f"#{slug}")

    output = format_markdown(result)
    assert f"`{file_path}:12`" in output
    assert explanation["safeExample"] in output
    assert f"[Rule guidance]({explanation['docsUrl']})" in output
    rerun_guidance = "Rerun the original plugin-scanner command from the directory where you ran it."
    assert rerun_guidance in output

    run = json.loads(format_sarif(result))["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["helpUri"] == explanation["docsUrl"]
    assert explanation["safeExample"] in rule["help"]["text"]
    assert rerun_guidance in rule["help"]["text"]
    assert run["results"][0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": file_path},
        "region": {"startLine": 12},
    }


def test_broad_workflow_permissions_point_to_the_declaration(tmp_path: Path):
    workflow = tmp_path / ".github/workflows/scan.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("name: Scan\n\npermissions: write-all\n", encoding="utf-8")

    (finding,) = check_no_write_all_permissions(tmp_path).findings
    assert Path(finding.file_path or "") == Path(".github/workflows/scan.yml")
    assert finding.line_number == 3


def test_fail_on_severity_trips_exit_code():
    exit_code = main([str(FIXTURES / "bad-plugin"), "--fail-on-severity", "high"])
    assert exit_code == 1


def test_sarif_cli_format_is_parseable(capsys):
    exit_code = main([str(FIXTURES / "bad-plugin"), "--format", "sarif"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"

"""Report analyzer failures without publishing third-party diagnostics."""

from pathlib import Path

import pytest

from codex_plugin_scanner.integrations import cisco_mcp_scanner, cisco_skill_scanner
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.integrations.scanner_subprocess import ScannerProcessResult
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import format_json, format_markdown, format_sarif
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"
PRIVATE_DIAGNOSTIC = "private analyzer diagnostic"


@pytest.mark.parametrize(
    "override",
    [
        {"status": "interrupted"},
        {"status": "skipped"},
        {"targets_scanned": True},
        {"skipped_inputs": "false"},
        {"analyzer_gaps": {}},
        {"analyzers_used": []},
        {"analyzers_used": [None]},
    ],
)
def test_inconsistent_subprocess_coverage_retains_real_findings(override):
    payload = {
        "status": "enabled",
        "message": PRIVATE_DIAGNOSTIC,
        "analyzers_used": ["yara"],
        "analyzer_gaps": [],
        "targets_scanned": 1,
        "skipped_inputs": False,
        "findings": [
            {
                "rule_id": "CISCO-MCP-SCRIPT-INJECTION",
                "severity": "high",
                "description": PRIVATE_DIAGNOSTIC,
                "line_number": False,
            }
        ],
        **override,
    }
    summary = cisco_mcp_scanner._summary_from_payload(payload)
    assert "invalid-report" in summary.analyzer_gaps
    assert summary.findings_by_severity["high"] == 1
    assert summary.findings[0].line_number is None
    assert "startup call" in summary.findings[0].description
    assert PRIVATE_DIAGNOSTIC not in repr(summary)


def test_mcp_loader_failure_withholds_diagnostics(monkeypatch, tmp_path):
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")

    def fail_to_load(**_kwargs):
        raise RuntimeError(PRIVATE_DIAGNOSTIC)

    monkeypatch.setattr(cisco_mcp_scanner, "_load_mcp_scanner_components", fail_to_load)

    summary = cisco_mcp_scanner._run_cisco_mcp_scan_in_process(tmp_path, mode="auto", timeout_seconds=None)

    assert summary.status == CiscoIntegrationStatus.FAILED
    assert "failed to load its analyzers" in summary.message
    assert PRIVATE_DIAGNOSTIC not in summary.message


def test_mcp_analysis_failure_withholds_diagnostics(monkeypatch, tmp_path):
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")

    class FailingAnalyzer:
        async def analyze(self, _content, _context):
            raise RuntimeError(PRIVATE_DIAGNOSTIC)

    monkeypatch.setattr(
        cisco_mcp_scanner, "_load_mcp_scanner_components", lambda **_kwargs: {"YaraAnalyzer": FailingAnalyzer}
    )

    summary = cisco_mcp_scanner._run_cisco_mcp_scan_in_process(tmp_path, mode="on", timeout_seconds=None)

    assert summary.status == CiscoIntegrationStatus.FAILED
    assert summary.analyzer_gaps == ("yara",)
    assert PRIVATE_DIAGNOSTIC not in summary.message


@pytest.mark.parametrize("stdout,stderr", [(PRIVATE_DIAGNOSTIC, ""), ("", PRIVATE_DIAGNOSTIC)])
def test_isolated_mcp_failure_withholds_child_output(monkeypatch, tmp_path, stdout, stderr):
    monkeypatch.setattr(
        cisco_mcp_scanner,
        "run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(7, stdout, stderr),
    )

    summary = cisco_mcp_scanner._run_cisco_mcp_scan_isolated(tmp_path, mode="on", timeout_seconds=10, config_path=None)

    assert summary.status == CiscoIntegrationStatus.FAILED
    assert "exit code 7" in summary.message
    assert PRIVATE_DIAGNOSTIC not in summary.message


@pytest.mark.parametrize("stdout,stderr", [(PRIVATE_DIAGNOSTIC, ""), ("", PRIVATE_DIAGNOSTIC)])
def test_failed_skill_analyzer_output_is_absent_from_reports(monkeypatch, stdout, stderr):
    monkeypatch.setattr(cisco_skill_scanner, "_validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(
        cisco_skill_scanner,
        "run_bounded_scanner_process",
        lambda *_args, **_kwargs: ScannerProcessResult(7, stdout, stderr),
    )

    result = scan_plugin(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))

    assert any(integration.status == CiscoIntegrationStatus.FAILED for integration in result.integrations)
    for output in (format_json(result), format_markdown(result), format_sarif(result)):
        assert PRIVATE_DIAGNOSTIC not in output

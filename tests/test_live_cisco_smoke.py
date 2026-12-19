"""Live smoke coverage for the Cisco scanner integrations."""

from __future__ import annotations

import importlib.util
import os
from importlib import metadata as importlib_metadata
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations import cisco_mcp_scanner
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin
from scripts.scanner_calibration import run_calibration

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.skipif(
    importlib.util.find_spec("skill_scanner") is None,
    reason="cisco-ai-skill-scanner is not installed in this environment",
)
def test_live_cisco_scan_on_good_plugin() -> None:
    result = scan_plugin(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="on", cisco_policy="balanced"))

    integration = next(item for item in result.integrations if item.name == "cisco-skill-scanner")
    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    checks_by_name = {check.name: check for check in skill_security.checks}
    cisco_findings = [finding for finding in result.findings if finding.source == "cisco-skill-scanner"]

    assert integration.status == CiscoIntegrationStatus.ENABLED
    assert integration.findings_count == len(cisco_findings)
    assert checks_by_name["Cisco skill scan completed"].passed is True
    assert checks_by_name["No elevated Cisco skill findings"].applicable is True


@pytest.fixture
def cisco_mcp_installed() -> None:
    try:
        importlib_metadata.distribution("cisco-ai-mcp-scanner")
    except importlib_metadata.PackageNotFoundError:
        pytest.skip("cisco-ai-mcp-scanner is not installed in this environment")


@pytest.mark.usefixtures("cisco_mcp_installed")
def test_local_worker_matches_full_sdk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in cisco_mcp_scanner._CISCO_MCP_SECRET_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".mcp.json").write_text('{"mcpServers":{"sample":{"command":"python","args":["server.py"]}}}')
    (tmp_path / "server.py").write_text('import os, sys\nprint(os.environ["SAMPLE_SETTING"])\nsys.stdin.read()\n')

    worker = cisco_mcp_scanner.run_cisco_mcp_scan(tmp_path)
    full = cisco_mcp_scanner._run_cisco_mcp_scan_in_process(tmp_path)
    assert worker.status == CiscoIntegrationStatus.ENABLED
    assert not worker.analyzer_gaps
    assert "CISCO-MCP-CREDENTIAL-HARVESTING" in {finding.rule_id for finding in worker.findings}
    assert cisco_mcp_scanner._summary_payload(worker) == cisco_mcp_scanner._summary_payload(full)


@pytest.mark.usefixtures("cisco_mcp_installed")
def test_live_cisco_mcp_scan_on_bad_plugin() -> None:
    assert importlib_metadata.version("litellm") == "1.112.4"

    result = scan_plugin(FIXTURES / "bad-plugin", ScanOptions(cisco_mcp_scan="on"))

    integration = next(item for item in result.integrations if item.name == "cisco-mcp-scanner")
    cisco_findings = [finding for finding in result.findings if finding.source == "cisco-mcp-scanner"]

    assert integration.status == CiscoIntegrationStatus.ENABLED
    assert integration.findings_count == len(cisco_findings)


@pytest.mark.usefixtures("cisco_mcp_installed")
@pytest.mark.skipif(os.name == "nt", reason="network-denied containment is unavailable on Windows")
def test_live_high_confidence_calibration() -> None:
    report = run_calibration(include_behavior=True)
    cases = {case["id"]: case for case in report["cases"] if case["id"].startswith("discovery-")}
    assert {key: case["outcome"] for key, case in cases.items()} == {
        "discovery-read-only": "true_negative",
        "discovery-write-all": "true_positive",
    }
    assert all(case["confidence"] == "high" and case["reproducible"] for case in cases.values())
    assert report["metrics"]["correctnessByConfidence"]["high"] == {"correct": 2, "labeled": 2}

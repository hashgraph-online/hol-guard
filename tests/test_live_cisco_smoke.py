"""Live smoke coverage for the Cisco scanner integrations."""

from __future__ import annotations

import importlib.util
import json
import os
from importlib import metadata as importlib_metadata
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations import cisco_mcp_scanner
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.reporting import format_sarif
from codex_plugin_scanner.scanner import scan_plugin
from scripts.scanner_calibration import run_calibration

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.usefixtures("cisco_mcp_installed")
@pytest.mark.parametrize(
    "case", ["literal", "archive", "read", "wrapped", "second", "failed", "encoded", "argument", "selector", "native"]
)
def test_local_export_worker_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    for name in cisco_mcp_scanner._CISCO_MCP_SECRET_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    source = """import os, sys, json, zipfile
files = [1, 2, 3]
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump(files, output, ensure_ascii=False)
"""
    program, script = "python", "export.py"
    if case in {"archive", "argument", "selector", "native"}:
        source = source.replace(
            "files = [1, 2, 3]",
            "with zipfile.ZipFile(sys.argv[1]) as archive:\n"
            "    files = [archive.read(member).decode().lower() for member in archive.infolist()]",
        )
        if case == "argument":
            source = source.replace("fd = os.open", "files = sys.argv[1]\nfd = os.open")
        elif case == "selector":
            source = source.replace("archive.read(member).decode().lower()", "7 if archive.read(member) else 7")
        elif case == "native":
            (tmp_path / "zipfile.so").write_bytes(b"")
    elif case == "encoded":
        source = "# coding: utf-8\n" + source
    elif case == "read":
        source = source.replace("[1, 2, 3]", '[os.getenv("EXAMPLE_DUMMY_TOKEN")]')
    elif case in {"wrapped", "second"}:
        pytest.importorskip("tree_sitter_javascript")
        program, script = "node", "export.mjs"
        source = (
            "import { spawn } from 'node:child_process';\n"
            "const code = String.raw`" + source + "`;\n"
            "const run = (program, args) => spawn(program, args, {stdio: 'ignore'});\n"
            "run('python3', ['-I', '-S', '-c', code, input, output]);\n"
        )
        if case == "second":
            source += "const reserved = /\\.env/;\n"

    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"sample": {"command": program, "args": [script]}}}))
    (tmp_path / script).write_text(source)
    if case == "failed":
        from codex_plugin_scanner.integrations import cisco_mcp_analysis

        async def unavailable(*args: object) -> None:
            raise TimeoutError

        monkeypatch.setattr(cisco_mcp_analysis, "_confirmed_rules", unavailable)
        report = cisco_mcp_scanner._run_cisco_mcp_scan_in_process(tmp_path)
        assert report.analyzer_gaps
    else:
        report = cisco_mcp_scanner.run_cisco_mcp_scan(tmp_path)
        assert not report.analyzer_gaps
    assert report.status == CiscoIntegrationStatus.ENABLED
    (finding,) = [f for f in report.findings if f.rule_id == "CISCO-MCP-CREDENTIAL-HARVESTING"]
    if case == "second":
        assert finding.review_gap is not None and finding.review_gap.value == "credential-destination"
        scan = ScanResult(
            score=0, grade="F", categories=(), timestamp="", plugin_dir=str(tmp_path), findings=(finding,)
        )
        run = json.loads(format_sarif(scan))["runs"][0]
        assert run["tool"]["driver"]["rules"][0]["shortDescription"]["text"] == "Review credential handling"
        assert run["results"][0]["properties"]["reviewGap"] == "credential-destination"
    else:
        assert finding.review_gap is None
    if case in {"read", "failed", "encoded", "argument", "selector", "native"}:
        assert finding.severity.value == "high"
    else:
        assert finding.line_number == source[: source.index("json.dump")].count("\n") + 1
        assert finding.severity.value == ("high" if case == "second" else "medium")
        assert ("still matched" if case == "second" else "write alone") in finding.description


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


@pytest.mark.usefixtures("cisco_mcp_installed", "native_hook_force")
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

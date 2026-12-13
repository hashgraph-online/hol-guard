"""Excluded archives are a coverage limitation, independent of the weighted score."""

import json
import zipfile
from pathlib import Path

import pytest

from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

OPTIONS = ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off")
RULE = "UNINSPECTED_PACKAGED_ARCHIVE"


def test_excluded_archives_count_once_without_disclosing_or_extracting(tmp_path: Path):
    manifest = tmp_path / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir()
    manifest.write_text('{"name":"demo","version":"1.0.0","description":"Demo plugin"}')
    baseline = scan_plugin(tmp_path, OPTIONS)
    with zipfile.ZipFile(tmp_path / "private-name.ZIP", "w") as archive:
        archive.writestr("private-member.txt", "member data")
    (tmp_path / "bundle.tar.gz").write_bytes(b"unknown")
    result = scan_plugin(tmp_path, OPTIONS)
    report = build_json_payload(result)
    checks = [
        c for category in result.categories for c in category.checks if any(f.rule_id == RULE for f in c.findings)
    ]
    assert len(checks) == 1
    assert not checks[0].completed and not checks[0].passed
    assert checks[0].message.startswith("2 ")
    assert result.score == baseline.score
    assert "check_coverage_incomplete" in report["universal"]["decision"]["reasonCodes"]
    assert report["universal"]["coverage"]["checkCoveragePercent"] < 100
    assert "private-" not in json.dumps(report)
    assert not (tmp_path / "private-member.txt").exists()


@pytest.mark.parametrize("suffix", [".zip", ".7z", ".rar", ".tar", ".gz", ".png"])
def test_declared_files_only(tmp_path: Path, suffix: str):
    server = {"command": "node", "args": ["./tool" + suffix]}
    (tmp_path / "kimi.plugin.json").write_text(json.dumps({"name": "demo", "mcpServers": {"local": server}}))
    (tmp_path / ("tool" + suffix)).write_bytes(b"unknown")
    (tmp_path / "unrelated.zip").write_bytes(b"unknown")
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="kimi", cisco_skill_scan="off", cisco_mcp_scan="off"))
    findings = [finding for finding in result.findings if finding.rule_id == RULE]
    assert len(findings) == int(suffix != ".png")
    if findings:
        assert findings[0].description.startswith("1 ")


def test_declared_archive_aliases_count_each_file_once(tmp_path: Path):
    server = {"command": "node", "args": ["./tool.zip", "./sub/../tool.zip", "./sub/tool.zip"]}
    (tmp_path / "kimi.plugin.json").write_text(json.dumps({"name": "demo", "mcpServers": {"local": server}}))
    (tmp_path / "sub").mkdir()
    (tmp_path / "tool.zip").write_bytes(b"unknown")
    (tmp_path / "sub/tool.zip").write_bytes(b"unknown")
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="kimi", cisco_skill_scan="off", cisco_mcp_scan="off"))
    (finding,) = (finding for finding in result.findings if finding.rule_id == RULE)
    assert finding.description.startswith("2 ")

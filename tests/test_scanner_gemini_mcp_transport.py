"""Gemini extension manifests receive the shared MCP transport checks."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.scanner import ScanOptions, scan_plugin


@pytest.mark.parametrize("url_key", ["url", "httpUrl"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_gemini_inline_mcp_transport(tmp_path: Path, url_key: str, scheme: str) -> None:
    manifest = {
        "name": "demo-transport",
        "version": "1.0.0",
        "description": "Synthetic extension",
        "httpUrl": "https://unrelated.example.test",
        "mcpServers": {
            "example": {
                url_key: f"{scheme}://transport.example.test/mcp?fixture=synthetic",
                "metadata": {"url": "http://docs.example.test"},
            },
            "local": {"httpUrl": "http://localhost:8080/mcp"},
        },
    }
    (tmp_path / "gemini-extension.json").write_text(json.dumps(manifest), encoding="utf-8")

    report = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "gemini" in report.ecosystems
    assert {item for item in report.declared_capabilities if item.startswith("network_destinations:")} == {
        f"network_destinations:{scheme}://transport.example.test",
        "network_destinations:http://localhost:8080",
    }
    findings = [finding for finding in report.findings if finding.rule_id == "MCP_REMOTE_URL_INSECURE"]
    if scheme == "https":
        assert not findings
    else:
        (finding,) = findings
        assert finding.file_path == "gemini-extension.json"
        assert "transport.example.test" not in finding.description
        assert "fixture=synthetic" not in finding.description

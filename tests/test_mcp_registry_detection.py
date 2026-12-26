"""Tests for detecting MCP Registry distributions alongside host plugins."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import mcp_credential_paths
from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.models import Finding, ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


@pytest.mark.parametrize("host", [Ecosystem.CODEX, Ecosystem.CLAUDE])
def test_scans_registry_mcp_distribution_alongside_host_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: Ecosystem
) -> None:
    plugin = tmp_path / f".{host.value}-plugin"
    plugin.mkdir()
    (plugin / "plugin.json").write_text('{"name":"lookup","version":"1.0.0"}', encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"lookup":{"url":"https://mcp.example.test/lookup"}}}', encoding="utf-8"
    )
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "name": "test.example/lookup",
                "version": "2.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://mcp.example.test/lookup"}],
            }
        ),
        encoding="utf-8",
    )

    candidates = detect_packages(tmp_path)
    assert {candidate.ecosystem for candidate in candidates} == {host, Ecosystem.MCP}
    assert [candidate.manifest_path.name for candidate in candidates if candidate.ecosystem is Ecosystem.MCP] == [
        "server.json"
    ]
    scanned_configs: list[str] = []
    config_findings = mcp_credential_paths._config_findings

    def record_config(plugin_root: Path, config: Path, config_name: str) -> list[Finding] | None:
        scanned_configs.append(config_name)
        return config_findings(plugin_root, config, config_name)

    monkeypatch.setattr(mcp_credential_paths, "_config_findings", record_config)
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert result.ecosystems == (host.value, "mcp")
    assert sorted(scanned_configs) == [".mcp.json", "server.json"]

"""Tests for detecting MCP Registry distributions alongside host plugins."""

import json
from pathlib import Path

from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


def test_scans_registry_mcp_distribution_alongside_host_plugin(tmp_path: Path) -> None:
    plugin = tmp_path / ".codex-plugin"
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
    assert {candidate.ecosystem for candidate in candidates} == {Ecosystem.CODEX, Ecosystem.MCP}
    assert [candidate.manifest_path.name for candidate in candidates if candidate.ecosystem is Ecosystem.MCP] == [
        "server.json"
    ]
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert result.ecosystems == ("codex", "mcp")

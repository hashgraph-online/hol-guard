"""Claude marketplace entries that carry component declarations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.artifact_graph import build_artifact_graph
from codex_plugin_scanner.ecosystems import _json_support
from codex_plugin_scanner.ecosystems.claude import ClaudeAdapter
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin
from tests.claude_marketplace_fixtures import write_marketplace as _write_marketplace
from tests.claude_marketplace_fixtures import write_target as _write_target


def test_explicit_manifest_combines_the_marketplace_components(tmp_path: Path) -> None:
    plugin = tmp_path / "forecast"
    manifest = {
        "name": "forecast-core",
        "version": "1.0.0",
        "defaultEnabled": True,
        "commands": "./base/summary.md",
        "agents": "./base/reviewer.md",
        "skills": "./base/explain",
        "outputStyles": "./base/brief.md",
        "experimental": {"themes": "./base/gray.json"},
        "hooks": [{"SessionStart": [{"matcher": "startup-original"}]}, "./base/hooks.json"],
        "mcpServers": {"forecast-service": {"command": "forecast"}},
        "lspServers": {"forecast-language": {"command": "forecast-language"}},
        "userConfig": {"format": {"type": "string"}},
        "channels": [{"server": "forecast-service"}],
    }
    entry = {
        "name": "forecast",
        "source": "./forecast",
        "version": "9.0.0",
        "description": "Catalog description",
        "defaultEnabled": False,
        "commands": {"caption": {"source": "./extra/caption.md"}},
        "agents": "./extra/editor.md",
        "skills": "./extra/format",
        "outputStyles": "./extra/long.md",
        "themes": "./extra/blue.json",
        "hooks": {"SessionStart": [{"matcher": "startup-added"}], "Stop": [{"matcher": "final-added"}]},
        "mcpServers": {"ignored-service": {}},
        "lspServers": {"ignored-language": {}},
        "userConfig": {"ignored": {}},
        "channels": [{"server": "ignored-service"}],
    }
    _write_marketplace(tmp_path, [entry])
    _write_target(plugin, ".claude-plugin/plugin.json", json.dumps(manifest))
    for relative in (
        "base/summary.md",
        "base/reviewer.md",
        "base/brief.md",
        "extra/caption.md",
        "extra/editor.md",
        "extra/long.md",
        "commands/default.md",
    ):
        _write_target(plugin, relative, "Write a forecast summary.")
    for relative in ("base/explain/SKILL.md", "extra/format/SKILL.md", "skills/weather/SKILL.md"):
        _write_target(
            plugin, relative, "---\nname: weather\ndescription: Format a forecast.\n---\n\nUse metric units.\n"
        )
    _write_target(plugin, "base/gray.json", "{}")
    _write_target(plugin, "extra/blue.json", "{}")
    _write_target(plugin, "base/hooks.json", '{"hooks":{"PostToolUse":[{"matcher":"followup-original"}]}}')

    adapter = ClaudeAdapter()
    candidates = [candidate for candidate in adapter.detect(tmp_path) if candidate.package_kind == "single-plugin"]
    assert len(candidates) == 1
    parsed = adapter.parse(candidates[0])
    assert parsed.name == "forecast-core"
    assert parsed.marketplace_entry_name == "forecast"
    assert parsed.version == "1.0.0"
    assert parsed.raw_manifest["defaultEnabled"] is False
    assert parsed.metadata["description"] == "Catalog description"
    assert parsed.components["commands"] == ("base/summary.md", "extra/caption.md")
    assert parsed.components["agents"] == ("base/reviewer.md", "extra/editor.md")
    assert parsed.components["skills"] == ("base/explain/SKILL.md", "extra/format/SKILL.md", "skills/weather/SKILL.md")
    assert parsed.components["output_styles"] == ("base/brief.md", "extra/long.md")
    assert parsed.components["themes"] == ("base/gray.json", "extra/blue.json")
    assert parsed.raw_manifest["hooks"] == {
        "SessionStart": [{"matcher": "startup-added"}],
        "PostToolUse": [{"matcher": "followup-original"}],
        "Stop": [{"matcher": "final-added"}],
    }
    assert all(
        parsed.raw_manifest[field] == manifest[field]
        for field in ("mcpServers", "lspServers", "userConfig", "channels")
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    reported = [
        package
        for package in result.packages
        if package.ecosystem == "claude" and package.package_kind == "single-plugin"
    ]
    assert len(reported) == 1
    assert reported[0].name == "forecast-core"
    assert reported[0].marketplace_entry_name == "forecast"
    assert {"hooks", "mcp_servers", "lsp_servers", "channels", "user_config"}.issubset(reported[0].components)
    assert any("extra/caption.md" in capability for capability in reported[0].declared_capabilities)
    assert all("ignored-service" not in capability for capability in reported[0].declared_capabilities)


def test_non_strict_entry_reports_a_component_conflict_with_the_explicit_manifest(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {"name": "listed", "source": "./report", "strict": False},
            {"name": "listed-extra", "source": "./report", "strict": False, "commands": "./extra.md"},
        ],
    )
    _write_target(tmp_path, "report/.claude-plugin/plugin.json", '{"name":"report","commands":"./base.md"}')
    _write_target(tmp_path, "report/base.md", "Use the report format.")
    _write_target(tmp_path, "report/extra.md", "Use the extra format.")

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    conflicts = [finding for finding in result.findings if finding.rule_id == "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT"]
    assert len(conflicts) == 1
    assert conflicts[0].file_path == ".claude-plugin/marketplace.json"
    assert "plugins[1]" in conflicts[0].description
    nodes = build_artifact_graph(result)["nodes"]
    assert isinstance(nodes, list)
    aliases = [node for node in nodes if node.get("name") == "report"]
    assert {node.get("marketplaceEntryName") for node in aliases} == {"listed", "listed-extra"}
    assert len({node["id"] for node in aliases}) == 2
    assert all("extra.md" not in capability for capability in result.declared_capabilities)


def test_entry_without_own_manifest_keeps_its_own_service_fields(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {
                "name": "news",
                "source": "./news",
                "strict": False,
                "hooks": "./hook-config.json",
                "mcpServers": {"news-service": {"command": "news"}},
                "lspServers": {"news-language": {"command": "news-language"}},
                "userConfig": {"format": {"type": "string"}},
                "channels": [{"server": "news-service"}],
            }
        ],
    )
    _write_target(tmp_path, "news/hook-config.json", '{"hooks":{"Stop":[]}}')

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    news = next(package for package in result.packages if package.name == "news")
    assert {"mcp_servers", "lsp_servers", "user_config", "channels"}.issubset(news.components)
    assert "hooks" not in news.components
    assert any("news-service" in capability for capability in news.declared_capabilities)
    assert any(finding.rule_id == "CLAUDE_MARKETPLACE_HOOKS_INVALID" for finding in result.findings)


@pytest.mark.parametrize(
    ("content", "valid"),
    [
        ('{"hooks":{"SessionStart":[]}}', True),
        ('{"SessionStart":[]}', False),
        ('{"hooks":{"SessionStart":{}}}', False),
    ],
)
def test_declared_hook_file_requires_a_wrapped_event_map(tmp_path: Path, content: str, valid: bool) -> None:
    _write_target(tmp_path, ".claude-plugin/plugin.json", '{"name":"report-tool","hooks":"./config/events.json"}')
    _write_target(tmp_path, "config/events.json", content)

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    findings = [finding.file_path for finding in result.findings if finding.rule_id == "CLAUDE_HOOKS_INVALID"]
    assert findings == ([] if valid else ["config/events.json"])


def test_claude_json_loader_handles_decoder_value_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write_target(tmp_path, "hooks/hooks.json", '{"hooks":{}}')

    def reject_input(_content: str) -> object:
        raise ValueError("fixture decoder limit")

    monkeypatch.setattr(_json_support.json, "loads", reject_input)
    assert _json_support.load_json_object(path, root=tmp_path) == {}


@pytest.mark.parametrize("own_manifest", [True, False])
def test_duplicate_entry_names_keep_separate_local_package_roots(tmp_path: Path, own_manifest: bool) -> None:
    _write_marketplace(tmp_path, [{"name": "shared", "source": "./one"}, {"name": "shared", "source": "./two"}])
    for root in ("one", "two"):
        _write_target(tmp_path, f"{root}/README.md", "A local plugin.")
        if own_manifest:
            _write_target(tmp_path, f"{root}/.claude-plugin/plugin.json", '{"name":"example"}')
    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    packages = [package for package in result.packages if package.package_kind == "single-plugin"]
    assert {Path(package.root_path).name for package in packages} == {"one", "two"}
    nodes = build_artifact_graph(result)["nodes"]
    assert isinstance(nodes, list)
    assert len({node["id"] for node in nodes if node.get("packageKind") == "single-plugin"}) == 2

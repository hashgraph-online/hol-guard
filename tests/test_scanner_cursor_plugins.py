"""Cursor's published plugin and marketplace manifest forms."""

import json
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.registry import resolve_ecosystem
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _write(root: Path, path: str, content: str) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _report(root: Path) -> dict[str, Any]:
    return build_json_payload(scan_plugin(root, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")))


def test_cursor_plugin_inventory_and_mixed_mcp_declarations(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".cursor-plugin/plugin.json",
        json.dumps(
            {
                "name": "forecast",
                "skills": "skills/**/SKILL.md",
                "rules": "rules/*.mdc",
                "agents": ["agents/forecast.md"],
                "commands": "commands",
                "hooks": {"after": [{"command": "true"}]},
                "mcpServers": [
                    "config/services.json",
                    {"inline": {"url": "https://inline.example"}},
                ],
            }
        ),
    )
    _write(tmp_path, "skills/SKILL.md", "---\nname: forecast\ndescription: Forecast example\n---\nHello.")
    _write(tmp_path, "rules/local.mdc", "Use the provided forecast range.")
    _write(tmp_path, "agents/forecast.md", "Check the forecast.")
    _write(tmp_path, "commands/forecast.md", "Show a forecast.")
    _write(tmp_path, "config/services.json", '{"mcpServers":{"forecast":{"url":"http://forecast.example"}}}')
    _write(tmp_path, ".cursor/mcp.json", '{"mcpServers":{"workspace":{"url":"https://workspace.example"}}}')

    cursor = resolve_ecosystem("cursor")
    assert cursor is not None
    assert len(detect_packages(tmp_path, cursor)) == 1
    report = _report(tmp_path)
    assert {"cursor", "mcp"} <= set(report["universal"]["artifact"]["surfaces"])
    assert any(
        finding["ruleId"] == "MCP_REMOTE_URL_INSECURE" and finding["filePath"] == "config/services.json"
        for finding in report["findings"]
    )
    graph = report["universal"]["artifactGraph"]
    cursor_package = next(node["id"] for node in graph["nodes"] if node.get("ecosystem") == "cursor")
    components = {edge["to"] for edge in graph["edges"] if edge["from"] == cursor_package}
    assert {"rules", "commands", "mcp_files"} <= {
        node["surfaceType"] for node in graph["nodes"] if node["id"] in components and node["kind"] == "surface"
    }


def test_cursor_marketplace_scans_local_children_and_marks_remote_entries_unchecked(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", '{"name":"root"}')
    _write(
        tmp_path,
        ".cursor-plugin/marketplace.json",
        '{"name":"catalog","plugins":[{"name":"local","source":"./plugins/local"},'
        '{"name":"remote","source":"https://example.com/remote"}]}',
    )
    _write(tmp_path, "plugins/local/.cursor-plugin/plugin.json", '{"name":"local","hooks":"config/hooks.json"}')
    _write(tmp_path, "plugins/local/config/hooks.json", '{"hooks":{}}')
    report = _report(tmp_path)
    graph = report["universal"]["artifactGraph"]
    assert len([node for node in graph["nodes"] if node.get("ecosystem") == "cursor"]) == 3
    coverage = report["universal"]["coverage"]
    assert coverage["completedCheckCount"] < coverage["applicableCheckCount"]
    assert "https://example.com/remote" not in json.dumps(report)


def test_cursor_refuses_linked_components_without_exposing_the_target(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    _write(root, ".cursor-plugin/plugin.json", '{"name":"forecast","mcpServers":"external.json"}')
    _write(tmp_path, "outside-fixture.json", '{"mcpServers":{}}')
    (root / "external.json").symlink_to(tmp_path / "outside-fixture.json")
    report = _report(root)
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])
    assert "outside-fixture.json" not in json.dumps(report)


@pytest.mark.parametrize("rules", ["rules", "rules/**/*.mdc"])
def test_cursor_counts_skipped_links_in_instruction_coverage(tmp_path: Path, rules: str) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", json.dumps({"name": "forecast", "rules": rules}))
    _write(tmp_path, "rules/local.mdc", "Local forecast instructions.")
    (tmp_path / "rules/linked.mdc").symlink_to(tmp_path / "missing-rule.mdc")
    report = _report(tmp_path)
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])


def test_cursor_nested_plugins_scan_declared_rules_and_refuse_invalid_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.checks import security

    _write(
        tmp_path,
        "plugins/weather/.cursor-plugin/plugin.json",
        json.dumps({"name": "weather", "rules": "rules/*.mdc", "mcpServers": "config\0.json"}),
    )
    _write(tmp_path, "plugins/weather/rules/local.mdc", "Local forecast instructions.")
    seen_rules: list[tuple[str, bool]] = []

    def record_rule(path: Path, content: str, *, declared: bool) -> bool:
        if path.suffix == ".mdc":
            seen_rules.append((path.as_posix(), declared))
        return False

    monkeypatch.setattr(security, "_has_risky_approval_default", record_rule)
    report = _report(tmp_path)
    assert "cursor" in report["universal"]["artifact"]["surfaces"]
    assert ("rules/local.mdc", True) in seen_rules
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])

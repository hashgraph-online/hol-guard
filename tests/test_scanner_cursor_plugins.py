"""Cursor's published plugin and marketplace manifest forms."""

import json
import os
from pathlib import Path
from typing import Any

import pytest
from codex_plugin_scanner.ecosystems.cursor import CursorAdapter
from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.registry import resolve_ecosystem
from codex_plugin_scanner.models import CheckResult, ScanOptions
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
        check["name"] == "No eval or Function constructor"
        for category in report["categories"]
        if category["name"].endswith("Cursor Plugin")
        for check in category["checks"]
    )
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


def test_unreadable_cursor_manifest_cannot_complete_component_coverage(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", "{")
    scan = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    coverage = next(
        check for category in scan.categories for check in category.checks if check.name == "Cursor package coverage"
    )
    assert not coverage.completed
    assert coverage.points == 0


def test_cursor_manifest_under_linked_directory_is_unchecked(tmp_path: Path) -> None:
    _write(tmp_path, "fixture/plugin.json", '{"name":"forecast"}')
    _write(
        tmp_path,
        "fixture/marketplace.json",
        '{"name":"forecast-market","plugins":[{"name":"forecast","source":"./forecast"}]}',
    )
    try:
        (tmp_path / ".cursor-plugin").symlink_to(tmp_path / "fixture", target_is_directory=True)
    except OSError as error:
        pytest.skip(f"Cannot create directory link: {error}")
    adapter = CursorAdapter()
    packages = [adapter.parse(candidate) for candidate in adapter.detect(tmp_path)]
    assert {package.package_kind for package in packages} == {"single-plugin", "marketplace"}
    assert all(package.manifest_parse_error and package.name is None for package in packages)
    report = _report(tmp_path)
    assert any(finding["ruleId"] == "CURSOR_MANIFEST_INVALID" for finding in report["findings"])
    coverage = report["universal"]["coverage"]
    assert coverage["completedCheckCount"] < coverage["applicableCheckCount"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Requires POSIX special files")
def test_cursor_skips_nonregular_entries_and_reports_incomplete_coverage(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", '{"name":"forecast","rules":"rules"}')
    _write(tmp_path, "rules/forecast.mdc", "Forecast instructions.")
    os.mkfifo(tmp_path / "rules" / "pending.mdc")
    adapter = CursorAdapter()
    [candidate] = adapter.detect(tmp_path)
    package = adapter.parse(candidate)
    assert package.components["rules"] == ("rules/forecast.mdc",)
    assert package.metadata["components_incomplete"] == "true"


def test_cursor_includes_inline_mcp_in_credential_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.checks import mcp_credential_paths

    _write(
        tmp_path,
        ".cursor-plugin/plugin.json",
        '{"name":"forecast","mcpServers":["config/service.json",'
        '{"forecast":{"command":"forecast-server","args":["forecast-settings.json"]}}]}',
    )
    _write(tmp_path, "config/service.json", '{"mcpServers":{}}')
    inspected: list[str] = []

    def record_value(value: str) -> list[str]:
        inspected.append(value)
        return []

    monkeypatch.setattr(mcp_credential_paths, "credential_locations", record_value)
    _report(tmp_path)
    assert "forecast-settings.json" in inspected


@pytest.mark.parametrize("ecosystem", ["auto", "cursor"])
def test_cursor_checks_a_shared_mcp_config_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ecosystem: str
) -> None:
    from codex_plugin_scanner.checks import security

    _write(tmp_path, ".cursor-plugin/plugin.json", '{"name":"forecast","mcpServers":"mcp.json"}')
    _write(tmp_path, "mcp.json", '{"mcpServers":{"forecast":{"url":"https://example.test/mcp"}}}')
    config = (tmp_path / "mcp.json").resolve()
    inspected: list[Path] = []
    original = security.check_mcp_transport_security

    def record_config(plugin_dir: Path, config_path: Path | None = None) -> CheckResult:
        inspected.append(config_path or plugin_dir / ".mcp.json")
        return original(plugin_dir, config_path)

    monkeypatch.setattr(security, "check_mcp_transport_security", record_config)
    result = scan_plugin(tmp_path, ScanOptions(ecosystem=ecosystem, cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert inspected.count(config) == 1
    assert any(package.ecosystem == "cursor" for package in result.packages)
    assert any(package.ecosystem == "mcp" for package in result.packages) is (ecosystem == "auto")


@pytest.mark.parametrize("rules", ["rules", "rules/**/*.mdc"])
def test_cursor_counts_skipped_links_in_instruction_coverage(tmp_path: Path, rules: str) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", json.dumps({"name": "forecast", "rules": rules}))
    _write(tmp_path, "rules/local.mdc", "Local forecast instructions.")
    (tmp_path / "rules/linked.mdc").symlink_to(tmp_path / "missing-rule.mdc")
    report = _report(tmp_path)
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])


@pytest.mark.parametrize("rules", ["rules/**/*.mdc", "rules/.next/pending.mdc"])
def test_cursor_marks_declared_excluded_paths_incomplete(tmp_path: Path, rules: str) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", json.dumps({"name": "forecast", "rules": rules}))
    _write(tmp_path, "rules/local.mdc", "Local forecast instructions.")
    _write(tmp_path, "rules/.next/pending.mdc", "Pending forecast instructions.")

    adapter = CursorAdapter()
    [candidate] = adapter.detect(tmp_path)
    package = adapter.parse(candidate)
    assert package.metadata["components_incomplete"] == "true"
    assert "rules/.next/pending.mdc" not in package.components.get("rules", ())
    report = _report(tmp_path)
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])


def test_cursor_reports_filesystem_inspection_error_as_unchecked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, ".cursor-plugin/plugin.json", '{"name":"forecast","mcpServers":"mcp.json"}')
    _write(tmp_path, "mcp.json", '{"mcpServers":{}}')
    original_is_symlink = Path.is_symlink

    def inspect_path(path: Path) -> bool:
        if path == tmp_path / "mcp.json":
            raise OSError("Fixture path is unavailable")
        return original_is_symlink(path)

    adapter = CursorAdapter()
    [candidate] = adapter.detect(tmp_path)
    monkeypatch.setattr(Path, "is_symlink", inspect_path)
    package = adapter.parse(candidate)
    assert package.manifest_parse_error is False
    assert package.metadata["components_incomplete"] == "true"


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

    # Native scans carry the same declared instruction-surface flag in the
    # request instead of invoking the retired current-runtime Python judge.
    from codex_plugin_scanner.checks import security_scan_batch

    original_request = security_scan_batch.request_for_file

    def record_native_rule(path: Path, content: str, *, declared: bool, **kwargs):
        if path.suffix == ".mdc":
            seen_rules.append((path.as_posix(), declared))
        return original_request(path, content, declared=declared, **kwargs)

    monkeypatch.setattr(security_scan_batch, "request_for_file", record_native_rule)
    report = _report(tmp_path)
    assert "cursor" in report["universal"]["artifact"]["surfaces"]
    assert ("rules/local.mdc", True) in seen_rules
    assert any(finding["ruleId"] == "CURSOR_COMPONENTS_UNCHECKED" for finding in report["findings"])

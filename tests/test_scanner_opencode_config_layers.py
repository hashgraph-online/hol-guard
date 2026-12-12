"""OpenCode scanner workspace config layering and diagnostics."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.opencode import check_opencode_plugins
from codex_plugin_scanner.ecosystems.opencode import OpenCodeAdapter
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin

OPTIONS = ScanOptions(ecosystem="opencode", cisco_skill_scan="off", cisco_mcp_scan="off")


def test_opencode_merges_project_config_and_dot_directory_config(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    (hidden / "plugins").mkdir(parents=True)
    (hidden / "plugins/report.ts").write_text("// Example reporting plugin.\n", encoding="utf-8")
    (hidden / "local-plugin").mkdir()
    (tmp_path / "opencode.json").write_text(
        '{"name":"report-tools","mcp":{"lookup":{"type":"local","enabled":true}},"plugins":["report-base"]}',
        encoding="utf-8",
    )
    (hidden / "opencode.jsonc").write_text(
        '{"mcp":{"lookup":{"enabled":false},"format":{"type":"local"}},"plugins":["./local-plugin"]}',
        encoding="utf-8",
    )

    adapter = OpenCodeAdapter()
    [candidate] = adapter.detect(tmp_path)
    package = adapter.parse(candidate)
    assert package.root_path == tmp_path
    assert package.name == "report-tools"
    assert package.raw_manifest["mcp"] == {"lookup": {"type": "local", "enabled": False}, "format": {"type": "local"}}
    assert package.raw_manifest["plugins"] == ["report-base", "./local-plugin"]
    assert package.components["plugin_modules"] == (".opencode/plugins/report.ts",)
    assert check_opencode_plugins(package).passed


@pytest.mark.parametrize("root_config", ['{"name":"report-tools"}', "[]"])
def test_opencode_reports_each_invalid_config_at_its_path(tmp_path: Path, root_config: str) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    (hidden / "opencode.json").write_text("Incomplete configuration.", encoding="utf-8")
    (tmp_path / "opencode.json").write_text(root_config, encoding="utf-8")

    result = scan_plugin(tmp_path, OPTIONS)

    assert len(result.packages) == 1
    expected = {".opencode/opencode.json"}
    if root_config == "[]":
        expected.add("opencode.json")
    assert {f.file_path for f in result.findings if f.rule_id == "OPENCODE_CONFIG_INVALID"} == expected


def test_opencode_points_to_the_config_that_declared_each_finding(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    (hidden / "local-plugin").mkdir()
    (tmp_path / "opencode.json").write_text(
        '{"mcp":42,"plugins":{"inherited":"./missing-root","overridden":"./missing-old"}}',
        encoding="utf-8",
    )
    (hidden / "opencode.json").write_text(
        '{"plugins":{"overridden":"./local-plugin","missing":"./missing-nested"}}',
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, OPTIONS)

    assert {(f.file_path, f.description) for f in result.findings if f.rule_id == "OPENCODE_PLUGIN_PATH_MISSING"} == {
        ("opencode.json", 'The plugin reference "./missing-root" does not exist.'),
        (".opencode/opencode.json", 'The plugin reference "./missing-nested" does not exist.'),
    }
    assert [f.file_path for f in result.findings if f.rule_id == "OPENCODE_MCP_INVALID"] == ["opencode.json"]


@pytest.mark.parametrize("nested_names", [(".mcp.json",), ("mcp.json",), (".mcp.json", "mcp.json")])
def test_opencode_keeps_mcp_security_checks_for_both_config_directories(
    tmp_path: Path,
    nested_names: tuple[str, ...],
) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    for directory in (tmp_path, hidden):
        (directory / "opencode.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text("{", encoding="utf-8")
    for name in nested_names:
        (hidden / name).write_text("{", encoding="utf-8")

    result = scan_plugin(tmp_path, OPTIONS)

    assert len(result.packages) == 1
    assert {f.file_path for f in result.findings if f.rule_id == "MCP_CONFIG_INVALID_JSON"} == {
        ".mcp.json",
        *(f".opencode/{name}" for name in nested_names),
    }

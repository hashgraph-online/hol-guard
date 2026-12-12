"""OpenCode scanner workspace config layering and diagnostics."""

import json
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


def test_opencode_checks_v1_tuples_and_v2_objects_from_their_declaring_files(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    (hidden / "plugin").mkdir(parents=True)
    (hidden / "plugin/preview.tsx").write_text("// Preview fixture.\n", encoding="utf-8")
    (hidden / "local").mkdir()
    (tmp_path / "opencode.json").write_text(
        json.dumps({"plugin": [["./missing-legacy.ts", {}]]}),
        encoding="utf-8",
    )
    (hidden / "opencode.json").write_text(
        json.dumps(
            {
                "plugin": [["./plugin/preview.tsx", {}]],
                "plugins": [{"package": "./local"}, {"package": "./missing-v2", "options": {"label": "private-value"}}],
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, OPTIONS)

    findings = [f for f in result.findings if f.rule_id.startswith("OPENCODE_PLUGIN_PATH_")]
    assert {(f.rule_id, f.file_path) for f in findings} == {
        ("OPENCODE_PLUGIN_PATH_MISSING", "opencode.json"),
        ("OPENCODE_PLUGIN_PATH_MISSING", ".opencode/opencode.json"),
    }
    assert len(findings) == 2
    assert all("private-value" not in f.description for f in findings)
    assert "plugin_modules" in result.packages[0].components


def test_opencode_reports_v2_files_and_withholds_absolute_file_urls(tmp_path: Path) -> None:
    absolute = (tmp_path / "local").as_uri()
    (tmp_path / "preview.ts").write_text("// Preview fixture.\n", encoding="utf-8")
    (tmp_path / "opencode.json").write_text(
        json.dumps({"plugins": ["./preview.ts", {"package": absolute}]}),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, OPTIONS)

    findings = [f for f in result.findings if f.rule_id.startswith("OPENCODE_PLUGIN_PATH_")]
    assert {f.rule_id for f in findings} == {"OPENCODE_PLUGIN_PATH_NOT_DIRECTORY", "OPENCODE_PLUGIN_PATH_UNSAFE"}
    assert all(f.file_path == "opencode.json" and absolute not in f.description for f in findings)

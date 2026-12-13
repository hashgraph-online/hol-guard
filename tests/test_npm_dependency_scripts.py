"""Regression coverage for npm dependency lifecycle evidence."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.npm_dependency_scripts import check_npm_dependency_scripts
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

RULE_ID = "NPM_DEPENDENCY_INSTALL_SCRIPTS"
OPTIONS = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")


def write_lockfile(path: Path, entries: dict[str, object], version: int = 3) -> None:
    path.write_text(json.dumps({"lockfileVersion": version, "packages": entries}), encoding="utf-8")


@pytest.mark.parametrize("version", [2, 3])
def test_scan_reports_only_dependency_markers_without_changing_score(tmp_path: Path, version: int) -> None:
    (tmp_path / "mcp.json").write_text(
        '{"mcpServers":{"fixture":{"url":"https://example.test/mcp"}}}', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    lockfile = tmp_path / "package-lock.json"
    write_lockfile(lockfile, {"": {"hasInstallScript": True}}, version)
    baseline = scan_plugin(tmp_path, OPTIONS)
    assert all(finding.rule_id != RULE_ID for finding in baseline.findings)
    write_lockfile(lockfile, {"node_modules/fixture-dep": {"hasInstallScript": True}}, version)

    result = scan_plugin(tmp_path, OPTIONS)
    (finding,) = [item for item in result.findings if item.rule_id == RULE_ID]

    assert result.score == baseline.score
    assert finding.file_path == "package-lock.json"
    assert finding.severity.value == "info"
    assert "1 dependency package" in finding.description
    assert "node_modules/fixture-dep" not in json.dumps(build_json_payload(result))


def test_shrinkwrap_metadata_takes_precedence(tmp_path: Path) -> None:
    write_lockfile(tmp_path / "package-lock.json", {"node_modules/fixture-dep": {"hasInstallScript": True}})
    write_lockfile(tmp_path / "npm-shrinkwrap.json", {"node_modules/fixture-dep": {"hasInstallScript": False}})

    check = check_npm_dependency_scripts(tmp_path)

    assert check.applicable and check.completed and not check.findings
    (tmp_path / "package-lock.json").unlink()
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "mcp.json").write_text(
        '{"mcpServers":{"fixture":{"url":"https://example.test/mcp"}}}', encoding="utf-8"
    )
    result = scan_plugin(tmp_path, OPTIONS)
    assert all(finding.rule_id != "DEPENDENCY_LOCKFILE_MISSING" for finding in result.findings)


def test_older_lockfile_is_incomplete(tmp_path: Path) -> None:
    write_lockfile(tmp_path / "package-lock.json", {}, version=1)

    check = check_npm_dependency_scripts(tmp_path)

    assert check.applicable and not check.completed and not check.findings


def test_linked_shrinkwrap_is_incomplete_and_does_not_fall_back(tmp_path: Path) -> None:
    lockfile = tmp_path / "package-lock.json"
    write_lockfile(lockfile, {"node_modules/fixture-dep": {"hasInstallScript": True}})
    (tmp_path / "npm-shrinkwrap.json").symlink_to(lockfile)

    check = check_npm_dependency_scripts(tmp_path)

    assert check.applicable and not check.completed and not check.findings


def test_marketplace_keeps_child_markers_and_incomplete_coverage(tmp_path: Path) -> None:
    marketplace = tmp_path / ".agents/plugins/marketplace.json"
    marketplace.parent.mkdir(parents=True)
    marketplace.write_text(
        '{"name":"fixture","plugins":[{"name":"demo","source":{"source":"local","path":"./demo"}}]}',
        encoding="utf-8",
    )
    plugin_manifest = tmp_path / "demo/.codex-plugin/plugin.json"
    plugin_manifest.parent.mkdir(parents=True)
    plugin_manifest.write_text('{"name":"demo","version":"1.0.0"}', encoding="utf-8")
    lockfile = tmp_path / "demo/package-lock.json"
    entries: dict[str, object] = {"node_modules/fixture-dep": {"hasInstallScript": True}}
    write_lockfile(lockfile, entries)
    complete = build_json_payload(scan_plugin(tmp_path, OPTIONS))["universal"]["coverage"]
    write_lockfile(lockfile, {**entries, "node_modules/other-dep": {"hasInstallScript": "yes"}})

    result = scan_plugin(tmp_path, OPTIONS)
    (finding,) = [item for item in result.findings if item.rule_id == RULE_ID]
    partial = build_json_payload(result)["universal"]["coverage"]

    assert finding.file_path == "demo/package-lock.json"
    assert partial["applicableCheckCount"] == complete["applicableCheckCount"]
    assert partial["completedCheckCount"] == complete["completedCheckCount"] - 1

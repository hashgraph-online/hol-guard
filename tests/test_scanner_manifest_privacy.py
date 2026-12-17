"""Untrusted manifest fields must not become report copy or graph identities."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.action_scan_reports import prepare_action_scan_reports
from codex_plugin_scanner.checks.best_practices import check_skills_directory
from codex_plugin_scanner.github_reporting import build_scan_pr_comment_body
from codex_plugin_scanner.manifest_report import report_name, report_version
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


@pytest.mark.parametrize("name", ["https://marker.internal", "Authorization: Bearer marker", "marker.local"])
def test_shareable_outputs_exclude_manifest_values(tmp_path: Path, name: str) -> None:
    plugin = tmp_path / "plugin"
    manifest = plugin / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir(parents=True)
    outside = tmp_path / "marker-skills"
    outside.mkdir()
    manifest.write_text(
        json.dumps(
            {
                "name": name,
                "version": "/home/marker-version/private",
                "description": "marker-prompt",
                "skills": str(outside),
                "apps": ["/home/marker-app/private"],
            }
        )
    )
    result = scan_plugin(plugin, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    assert not check_skills_directory(plugin).passed
    assert result.packages[0].name is None
    assert result.packages[0].version is None
    rules = [finding.rule_id for finding in result.findings]
    assert rules.count("PLUGIN_JSON_UNSAFE_PATH") == 2
    assert "PLUGIN_JSON_BAD_SEMVER" in rules
    assert "PLUGIN_JSON_BAD_NAME" in rules

    for output_format in ("json", "markdown", "sarif", "text"):
        sidecars: list[str] = []
        output, annotations = prepare_action_scan_reports(
            result,
            output_format=output_format,
            profile="default",
            policy_pass=False,
            raw_score=result.score,
            release_baseline=None,
            workspace=str(plugin),
            include_annotations=True,
            universal_output="report.json",
            stage_sidecar=sidecars.append,
        )
        assert sidecars and annotations
        assert "marker" not in output + str(annotations) + "".join(sidecars)
        if output_format in ("json", "sarif"):
            assert "PLUGIN_JSON_UNSAFE_PATH" in output
    comment = build_scan_pr_comment_body(
        result=result, profile="default", policy_pass=False, style="detailed", max_findings_to_render=50
    )
    assert "marker" not in comment


def test_keep_public_package_identifiers_and_release_versions() -> None:
    assert report_name("@sample-org/weather.tools") == "@sample-org/weather.tools"
    assert report_name("test.example/lookup") == "test.example/lookup"
    assert report_name("marker.internal/lookup") is None
    assert report_version("v2.1.0-rc.2+build") == "v2.1.0-rc.2+build"
    assert report_version("winter-edition") == "winter-edition"
    assert report_version("ghp_marker") is None
    assert report_version("marker.internal") is None
    assert report_name("127.0.0.1") is None
    assert report_version("1.0.0\nAuthorization: Bearer marker") is None
    assert report_name("ghp_marker") is None


def test_component_paths_hide_both_custom_keys_and_values(tmp_path: Path) -> None:
    manifest = tmp_path / ".claude-plugin" / "plugin.json"
    manifest.parent.mkdir()
    manifest.write_text(json.dumps({"name": "weather", "marker-key": [{"path": "/home/marker"}]}))
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="claude", cisco_skill_scan="off", cisco_mcp_scan="off"))
    paths = [finding for finding in result.findings if finding.rule_id == "CLAUDE_PATH_NOT_RELATIVE"]
    assert len(paths) == 1
    assert "path" in paths[0].description
    assert "marker" not in str(result.categories)


def test_skipped_entries_retain_reasons_without_private_sources(tmp_path: Path) -> None:
    manifest = tmp_path / ".agents" / "plugins" / "marketplace.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        json.dumps(
            {
                "name": "sample",
                "plugins": [
                    {"name": "marker.internal", "source": {"source": "https://marker.internal", "path": "/marker"}},
                    {"name": "weather", "source": {"source": "local", "path": "/home/marker"}, "policy": "marker"},
                ],
            }
        )
    )
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="codex"))
    assert len(result.skipped_targets) == 2
    assert result.skipped_targets[1].name == "weather"
    assert "marker" not in str(result.skipped_targets)
    assert "marker" not in str(result.categories)
    assert any(f.rule_id == "MARKETPLACE_UNSAFE_SOURCE" for f in result.findings)

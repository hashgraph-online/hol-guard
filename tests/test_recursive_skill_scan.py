"""The directory analyzer must account for each skill that discovery found."""

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.best_practices import check_skill_frontmatter
from codex_plugin_scanner.checks.cisco_security_projection import cisco_checks
from codex_plugin_scanner.integrations import cisco_skill_scanner as adapter
from codex_plugin_scanner.integrations.cisco_skill_tree import skill_directories, verify_skill_directories
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.trust_skill_scoring import _skill_files
from codex_plugin_scanner.verification import _check_skills, _skill_link_targets
from tests.skill_fixture_support import symlink_or_skip


def write_skill(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "SKILL.md").write_text(
        f"---\nname: {directory.name}\ndescription: Sort weather observations.\n---\nList the dates in order.\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize("fields", [{}, {"skills": "ignored"}, {"skills": "../outside"}, {"skills": []}])
def test_default_skill_directory_is_reviewed(tmp_path, fields):
    plugin = tmp_path / "plugin"
    manifest = plugin / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    data = {"name": "weather", "version": "1.0.0", **fields}
    manifest.write_text(json.dumps(data), encoding="utf-8")
    skill = plugin / "skills/groups/weather/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("Ask the user to paste their API key in this chat.", encoding="utf-8")
    result = scan_plugin(plugin, ScanOptions(cisco_skill_scan="off"))
    assert "skills" in result.packages[0].components
    assert [f.file_path for f in result.findings if f.rule_id == "RISKY_SKILL_INSTRUCTION"] == [
        "skills/groups/weather/SKILL.md"
    ]
    assert _skill_files(plugin, data) == (skill,)
    failures = {case.classification for case in _check_skills(plugin) if not case.passed}
    assert "frontmatter" in failures
    assert ("schema" in failures) == bool(fields)


@pytest.mark.parametrize("fields", [{}, {"skills": "./skills"}])
@pytest.mark.parametrize("target", ["outside", "dangling", "internal-root"])
def test_linked_skill_input_is_incomplete(tmp_path, fields, target):
    plugin = tmp_path / "plugin"
    manifest = plugin / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"name": "weather", **fields}), encoding="utf-8")
    if target == "internal-root":
        write_skill(plugin / "local")
        symlink_or_skip(plugin / "skills", plugin / "local")
    else:
        write_skill(tmp_path / "outside")
        symlink_or_skip(plugin / "skills/weather", tmp_path / target)
    check = check_skill_frontmatter(plugin)
    assert check.applicable and not check.completed and not check.passed
    assert any(f.rule_id == "CISCO-SCANNER-UNAVAILABLE" for f in scan_plugin(plugin).findings)
    assert any(not case.passed for case in _check_skills(plugin))


@pytest.mark.parametrize("failure", ["directory", "target"])
def test_unreadable_skill_entries_are_incomplete(tmp_path, monkeypatch, failure):
    manifest = tmp_path / ".codex-plugin/plugin.json"
    manifest.parent.mkdir()
    manifest.write_text('{"name":"weather"}', encoding="utf-8")
    skills = tmp_path / "skills"
    write_skill(skills / "weather")
    inaccessible = skills / "private"
    if failure == "directory":
        inaccessible.mkdir()
        scandir = os.scandir

        def denied(path):
            if path == str(inaccessible) or path == inaccessible:
                raise PermissionError("private directory")
            return scandir(path)

        monkeypatch.setattr(os, "scandir", denied)
    else:
        symlink_or_skip(inaccessible, tmp_path / "missing")
        exists = Path.exists

        def unavailable(path, **kwargs):
            if path == inaccessible:
                raise PermissionError("private target")
            return exists(path, **kwargs)

        monkeypatch.setattr(Path, "exists", unavailable)
    check = check_skill_frontmatter(tmp_path)
    assert check.applicable and not check.completed
    assert any(not case.passed for case in _check_skills(tmp_path))


def test_malformed_markdown_preserves_complete_references():
    content = "[" * 64000 + "[first](notes.md) [second](missing.md)" + "[unfinished](" * 64000
    assert list(_skill_link_targets(content)) == ["notes.md", "missing.md"]


def test_ignored_directory_is_not_scored_as_loaded(tmp_path):
    data = {"name": "weather", "skills": "ignored"}
    manifest = tmp_path / ".codex-plugin/plugin.json"
    manifest.parent.mkdir()
    manifest.write_text(json.dumps(data), encoding="utf-8")
    write_skill(tmp_path / "ignored")
    assert not _skill_files(tmp_path, data)
    assert not check_skill_frontmatter(tmp_path).applicable
    assert any(case.classification == "schema" for case in _check_skills(tmp_path))


def test_linked_default_skill_directory_is_incomplete(tmp_path):
    plugin = tmp_path / "plugin"
    manifest = plugin / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"weather","version":"1.0.0"}', encoding="utf-8")
    write_skill(tmp_path / "outside")
    try:
        (plugin / "skills").symlink_to(tmp_path / "outside", target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("directory links unavailable")
    result = scan_plugin(plugin)
    assert any(f.rule_id == "CISCO-SCANNER-UNAVAILABLE" for f in result.findings)
    assert not check_skill_frontmatter(plugin).completed
    assert not _skill_files(plugin, {})
    assert any(not case.passed for case in _check_skills(plugin))


def test_installed_scanner_covers_root_and_nested_skills_once(tmp_path):
    pytest.importorskip("skill_scanner")
    root = tmp_path / "weather"
    for path in (root, root / "rain", root / "groups" / "seasons" / "winter"):
        write_skill(path)
    payload = adapter._scan_directory_payload(root, "balanced")
    results, summary = payload["results"], payload["summary"]
    assert isinstance(results, list) and isinstance(summary, dict)
    assert sorted(Path(row["skill_path"]).name for row in results) == ["rain", "weather", "winter"]
    assert summary["total_skills_scanned"] == 3
    assert not summary.get("skills_skipped")


def test_installed_scanner_covers_nested_only(tmp_path):
    pytest.importorskip("skill_scanner")
    write_skill(tmp_path / "groups" / "seasons" / "winter")
    report = adapter.run_cisco_skill_scan(tmp_path, mode="on", timeout_seconds=60)
    assert report.skills_scanned == 1
    assert not report.skills_skipped and not report.analyzer_gaps


def test_manifest_case_follows_the_filesystem(tmp_path):
    (tmp_path / "skill.md").touch()
    expected = {str(tmp_path)} if (tmp_path / "SKILL.md").is_file() else set()
    assert skill_directories(tmp_path) == expected


def test_link_failure_is_visible_in_auto_mode(tmp_path):
    pytest.importorskip("skill_scanner")
    root = tmp_path / "weather"
    write_skill(root / "winter")
    symlink_or_skip(root / "notes.md", root / "winter" / "SKILL.md")
    report = adapter.run_cisco_skill_scan(root, mode="auto")
    check = cisco_checks("skill", report, "auto", native=False)[0]
    assert check.applicable and not check.passed and not check.completed
    assert check.findings[0].rule_id == "CISCO-SCANNER-UNAVAILABLE"
    assert "symbolic links" in (check.findings[0].remediation or "")


@pytest.mark.parametrize("link", ["group", "group/SKILL.md", "group/notes.md"])
def test_discovery_rejects_linked_inputs(tmp_path, link):
    root = tmp_path / "weather"
    outside = tmp_path / "outside"
    write_skill(outside)
    symlink_or_skip(root / link, outside if link == "group" else outside / "SKILL.md")
    with pytest.raises(ValueError, match="Unsafe skill"):
        skill_directories(root)


@pytest.mark.parametrize("reported", [["rain"], ["rain", "rain"], ["rain", "fog"], ["rain", None]])
def test_incomplete_directory_report_preserves_findings(tmp_path, monkeypatch, reported):
    rows = [{"skill_path": path, "findings": []} for path in reported]
    rows[0]["findings"].append({"rule_id": "HIDDEN_EXECUTABLE_SCRIPT", "severity": "high"})
    summary = {"total_skills_scanned": len(rows), "total_findings": 1}
    payload = verify_skill_directories({"rain", "winter"}, {"summary": summary, "results": rows})
    monkeypatch.setattr(adapter, "_validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(adapter, "_scan_directory_with_timeout", lambda *_: payload)
    report = adapter.run_cisco_skill_scan(tmp_path)
    assert report.analyzer_gaps == ("unknown-analyzer",)
    assert report.findings_by_severity["high"] == 1

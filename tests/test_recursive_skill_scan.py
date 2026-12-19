"""The directory analyzer must account for each skill that discovery found."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.skill_security import _availability_check
from codex_plugin_scanner.integrations import cisco_skill_scanner as adapter
from codex_plugin_scanner.integrations.cisco_skill_tree import skill_directories, verify_skill_directories
from tests.skill_fixture_support import symlink_or_skip


def write_skill(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "SKILL.md").write_text(
        f"---\nname: {directory.name}\ndescription: Sort weather observations.\n---\nList the dates in order.\n",
        encoding="utf-8",
    )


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
    check = _availability_check(report, "auto")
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

"""Coverage of skill resources outside the Markdown link graph."""

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.plugin_kit import cli as plugin_kit
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

OPTIONS = ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off")


def _skill(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "SKILL.md").write_text("---\nname: guide\ndescription: Read a map.\n---\nRead the map.\n", encoding="utf-8")
    return root


def _scan(root: Path):
    result = scan_plugin(root, OPTIONS)
    # A skipped optional provider would itself require review and mask a missing layout gap.
    result = replace(
        result,
        integrations=tuple(
            replace(item, status="completed", message="Fixture completion")
            if item.name.startswith("cisco-skill-scanner")
            else item
            for item in result.integrations
        ),
    )
    report = build_json_payload(result, source_revision="a" * 40)["universal"]
    gaps = [g for g in report["coverage"]["analyzerGaps"] if g["name"].startswith("skill-resources:")]
    findings = [f for f in result.findings if f.rule_id == "SKILL_RESOURCE_UNAVAILABLE"]
    return report["decision"], findings, gaps


@pytest.mark.parametrize("directory", ["assets", "references", "scripts"])
def test_unlinked_resource_symlink_records_partial_coverage(tmp_path, directory):
    root = _skill(tmp_path / "guide")
    nested = root / directory / "nested"
    nested.mkdir(parents=True)
    (nested / "map.txt").write_text("A map", encoding="utf-8")
    clean, findings, gaps = _scan(root)
    assert not findings and not gaps
    assert clean["safetyGate"] == "pass"
    try:
        (nested / "unreported-alias").symlink_to(tmp_path / "unreported-target", target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks unavailable")
    result, findings, gaps = _scan(root)
    assert [g["status"] for g in gaps] == ["partial"]
    assert [f.file_path for f in findings] == ["SKILL.md"]
    assert directory in findings[0].description
    assert "unreported-" not in repr((findings, gaps))
    assert result["safetyGate"] == "review"
    assert result["securityScore"] == clean["securityScore"]
    assert result["weightedScore"] == clean["weightedScore"]


def test_linked_resource_directory_is_never_enumerated(tmp_path, monkeypatch):
    from codex_plugin_scanner.checks import skill_resources

    # Exercise the supported prior Python route; native layout has its own descriptor tests.
    monkeypatch.setattr(skill_resources, "_native_layout_available", lambda: False)

    root = _skill(tmp_path / "guide")
    outside = tmp_path / "unreported-outside"
    outside.mkdir()
    try:
        (root / "assets").symlink_to(outside, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks unavailable")
    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", lambda _: pytest.fail("traversed an external directory"))
        check, gap = skill_resources.check_skill_resources(root, "skill-resources:1")
    assert not check.completed and gap and gap.status == "partial"
    assert "unreported-outside" not in repr((check, gap))


@pytest.mark.parametrize("limit", ["_MAX_DEPTH", "_MAX_ENTRIES"])
def test_budget_preserves_other_directory_checks(tmp_path, monkeypatch, limit):
    from codex_plugin_scanner.checks import skill_resources

    # Exercise the supported prior Python route; native layout has its own descriptor tests.
    monkeypatch.setattr(skill_resources, "_native_layout_available", lambda: False)

    root = _skill(tmp_path / "guide")
    (root / "scripts" / "one" / "two").mkdir(parents=True)
    (root / "assets").touch()
    monkeypatch.setattr(skill_resources, limit, 1)
    _, findings, gaps = _scan(root)
    assert len(gaps) == 1
    assert len(findings) == 2
    assert any("limit" in f.description and "scripts" in f.description for f in findings)
    assert any("assets" in f.description for f in findings)


def test_resource_folder_replaced_during_scan_cannot_pass(tmp_path, monkeypatch):
    from codex_plugin_scanner.checks import skill_resources

    # Exercise the supported prior Python route; native layout has its own descriptor tests.
    monkeypatch.setattr(skill_resources, "_native_layout_available", lambda: False)

    root = _skill(tmp_path / "guide")
    folder = root / "assets"
    folder.mkdir()
    outside = tmp_path / "unreported-outside"
    outside.mkdir()
    scan = os.scandir

    def replace_before_listing(target):
        try:
            folder.rename(root / "saved")
            folder.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError):
            pytest.skip("directory replacement unavailable")
        return scan(target)

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", replace_before_listing)
        check, gap = skill_resources.check_skill_resources(root, "skill-resources:1")
    assert not check.completed and gap and gap.status == "partial"
    assert "unreported-outside" not in repr((check, gap))


def test_directory_read_failure_is_redacted(tmp_path, monkeypatch):
    from codex_plugin_scanner.checks import skill_resources

    # Exercise the supported prior Python route; native layout has its own descriptor tests.
    monkeypatch.setattr(skill_resources, "_native_layout_available", lambda: False)

    root = _skill(tmp_path / "guide")
    (root / "references").mkdir()

    def denied(_):
        raise PermissionError("unreported-directory")

    monkeypatch.setattr(os, "scandir", denied)
    check, gap = skill_resources.check_skill_resources(root, "skill-resources:1")
    assert not check.passed and not check.completed
    assert gap and gap.status == "partial"
    assert "unreported-directory" not in repr((check, gap))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires named pipes")
def test_unlinked_pipe_in_portable_skill_is_not_accepted(tmp_path, monkeypatch):
    plugin = tmp_path / "map-library"
    skill = _skill(plugin / "skills" / "guide")
    (plugin / "plugin.json").write_text(
        json.dumps(
            {
                "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
                "name": "map-library",
                "description": "Read a map.",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: {"passed": True, "diagnostics": []})
    (skill / "scripts").mkdir()
    os.mkfifo(skill / "scripts" / "unreported-pipe")
    _, findings, gaps = _scan(tmp_path)
    assert [f.file_path for f in findings] == ["map-library/skills/guide/SKILL.md"]
    assert [g["status"] for g in gaps] == ["partial"]
    assert "unreported-pipe" not in repr((findings, gaps))

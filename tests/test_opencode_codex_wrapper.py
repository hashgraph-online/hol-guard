"""Keep authored or invalid Codex manifests visible beside OpenCode packages."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin


def _write_package(root: Path, manifest: dict[str, object]) -> None:
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "native-opencode-plugin",
                "version": "1.2.3",
                "description": "OpenCode package metadata.",
                "license": "MIT",
                "dependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    codex = root / ".codex-plugin"
    codex.mkdir()
    (codex / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


def _manifest(**fields: object) -> dict[str, object]:
    return {"name": "codex-compat", "version": "1.2.3", "description": "Codex compatibility.", **fields}


def _skill(root: Path, directory: str) -> None:
    skill = root / directory / "helper" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: helper\ndescription: Helper.\n---\nA harmless skill.\n", encoding="utf-8")


def _scan(root: Path) -> ScanResult:
    return scan_plugin(root, ScanOptions(ecosystem="auto", cisco_skill_scan="off", cisco_mcp_scan="off"))


@pytest.mark.parametrize("skills", [None, "./skills", "./skills/"])
def test_valid_opencode_compatibility_wrapper_stays_single_package(tmp_path: Path, skills: str | None) -> None:
    manifest = _manifest()
    if skills is not None:
        manifest["skills"] = skills
        _skill(tmp_path, "skills")
    _write_package(tmp_path, manifest)

    assert [item.ecosystem for item in detect_packages(tmp_path)] == [Ecosystem.OPENCODE]
    result = _scan(tmp_path)
    assert result.ecosystems == ("opencode",)
    assert not any(row.rule_id == "PLUGIN_JSON_RECOMMENDED_LICENSE" for row in result.findings)


@pytest.mark.parametrize(
    ("changes", "missing", "expected"),
    [
        ({"skills": "../outside-synthetic"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": "./skills/../skills"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": "skills"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": "./"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": ".//skills"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": "/outside-synthetic"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"name": "Authored Name"}, (), "PLUGIN_JSON_BAD_NAME"),
        ({"version": "not-semver"}, (), "PLUGIN_JSON_BAD_SEMVER"),
        ({"name": 7}, (), "PLUGIN_JSON_MISSING_NAME"),
        ({"version": False}, (), "PLUGIN_JSON_MISSING_VERSION"),
        ({"description": []}, (), "PLUGIN_JSON_MISSING_DESCRIPTION"),
        ({"description": ""}, (), "PLUGIN_JSON_MISSING_DESCRIPTION"),
        ({}, ("name",), "PLUGIN_JSON_MISSING_NAME"),
        ({}, ("version",), "PLUGIN_JSON_MISSING_VERSION"),
        ({}, ("description",), "PLUGIN_JSON_MISSING_DESCRIPTION"),
    ],
)
def test_invalid_codex_manifest_keeps_existing_diagnostic(
    tmp_path: Path, changes: dict[str, object], missing: tuple[str, ...], expected: str
) -> None:
    manifest = _manifest(**changes)
    for field in missing:
        del manifest[field]
    _write_package(tmp_path, manifest)
    _skill(tmp_path, "skills")

    assert {item.ecosystem for item in detect_packages(tmp_path)} == {Ecosystem.CODEX, Ecosystem.OPENCODE}
    result = _scan(tmp_path)
    assert set(result.ecosystems) == {"codex", "opencode"}
    assert any(row.rule_id == expected for row in result.findings)


@pytest.mark.parametrize("skills", ["./custom-skills", "./skills", False, ["./skills"]])
def test_noncanonical_or_missing_skill_declaration_keeps_codex(tmp_path: Path, skills: object) -> None:
    _write_package(tmp_path, _manifest(skills=skills))
    if skills == "./custom-skills":
        _skill(tmp_path, "custom-skills")

    assert {item.ecosystem for item in detect_packages(tmp_path)} == {Ecosystem.CODEX, Ecosystem.OPENCODE}
    result = _scan(tmp_path)
    assert set(result.ecosystems) == {"codex", "opencode"}
    assert any(category.name.endswith("Manifest Validation") for category in result.categories)


def test_external_symlink_is_not_a_compatibility_wrapper(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    root.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    _write_package(root, _manifest(skills="./skills"))
    try:
        (root / "skills").symlink_to(sibling, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlink unavailable")

    assert {item.ecosystem for item in detect_packages(root)} == {Ecosystem.CODEX, Ecosystem.OPENCODE}

"""Keep authored or invalid Codex manifests visible beside OpenCode packages."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from codex_plugin_scanner.checks import mcp_security, skill_security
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
        ({"skills": "ignored\x00path"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
        ({"skills": "./skills\x00"}, (), "PLUGIN_JSON_UNSAFE_PATH"),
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


@pytest.mark.parametrize("is_file", [False, True])
def test_canonical_skills_needs_real_directory(tmp_path: Path, is_file: bool) -> None:
    _write_package(tmp_path, _manifest(skills="./skills"))
    if is_file:
        (tmp_path / "skills").write_text("not a directory", encoding="utf-8")
    result = _scan(tmp_path)
    assert set(result.ecosystems) == {"codex", "opencode"}
    assert any(row.rule_id == "SKILLS_DIR_MISSING" for row in result.findings)


@pytest.mark.parametrize(
    "changes",
    [{"name": "codex-compat\n"}, {"version": "1.2.3\n"}, {"description": "  "}],
)
def test_legacy_validator_accepted_wrapper_has_no_extra_score(tmp_path: Path, changes: dict[str, object]) -> None:
    _write_package(tmp_path, _manifest())
    baseline = _scan(tmp_path)
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(json.dumps(_manifest(**changes)), encoding="utf-8")
    actual = _scan(tmp_path)
    assert actual.ecosystems == baseline.ecosystems == ("opencode",)
    assert actual.categories == baseline.categories
    assert actual.score == baseline.score


def test_invalid_wrapper_counts_shared_categories_and_providers_once(tmp_path: Path) -> None:
    _write_package(tmp_path, _manifest(skills="./skills"))
    _skill(tmp_path, "skills")
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "npx", "args": ["demo-mcp"]}}}), encoding="utf-8"
    )
    # These are real provider entrypoints in explicitly disabled mode. Wrap
    # only to count invocations, never to run a provider or the named command.
    with (
        patch.object(skill_security, "run_cisco_skill_scan", wraps=skill_security.run_cisco_skill_scan) as skill,
        patch.object(mcp_security, "run_cisco_mcp_scan", wraps=mcp_security.run_cisco_mcp_scan) as mcp,
    ):
        baseline = _scan(tmp_path)
        assert skill.call_count == mcp.call_count == 1
        skill.reset_mock()
        mcp.reset_mock()
        (tmp_path / ".codex-plugin" / "plugin.json").write_text(
            json.dumps(_manifest(version="not-semver", skills="./skills")), encoding="utf-8"
        )
        actual = _scan(tmp_path)
        assert skill.call_count == mcp.call_count == 1

    assert set(actual.ecosystems) == {"codex", "opencode"}
    assert any(row.rule_id == "PLUGIN_JSON_BAD_SEMVER" for row in actual.findings)
    common = {"Security", "Skill Security", "Operational Security", "Code Quality"}
    baseline_checks = {category.name: category.checks for category in baseline.categories if category.name in common}
    actual_common = [
        (category.name.split("] ", 1)[-1], category.checks)
        for category in actual.categories
        if category.name.split("] ", 1)[-1] in common
    ]
    assert len(actual_common) == len(common) and dict(actual_common) == baseline_checks
    unique = {"Manifest Validation", "Best Practices", "Marketplace"}
    assert unique <= {category.name.split("] ", 1)[-1] for category in actual.categories}
    earned = sum(check.points for category in actual.categories for check in category.checks)
    maximum = sum(check.max_points for category in actual.categories for check in category.checks)
    assert actual.score == round(earned / maximum * 100)
    assert actual.score < baseline.score

    # Explicit Codex still performs its full scan. Its unique check results
    # must survive exactly in the scoped dual-package result.
    codex_only = scan_plugin(tmp_path, ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off"))
    expected_unique = {category.name: category.checks for category in codex_only.categories if category.name in unique}
    actual_unique = {
        category.name.split("] ", 1)[-1]: category.checks
        for category in actual.categories
        if category.name.split("] ", 1)[-1] in unique
    }
    assert actual_unique == expected_unique
    assert not actual.plugin_results and actual.trust_report is None


@pytest.mark.parametrize("manifest_text", ['{"name":"codex-compat","author":{"name":"Synthetic"}}', "{"])
def test_authored_or_broken_codex_manifest_remains_full_dual_scan(tmp_path: Path, manifest_text: str) -> None:
    _write_package(tmp_path, _manifest())
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(manifest_text, encoding="utf-8")
    result = _scan(tmp_path)
    assert set(result.ecosystems) == {"codex", "opencode"}
    assert any(category.name == "[codex:.] Security" for category in result.categories)
    assert any(category.name == "[opencode:.] Security" for category in result.categories)

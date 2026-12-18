"""Tests for best practices checks."""

import json
import tempfile
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.best_practices import (
    check_codexignore,
    check_no_env_files,
    check_readme,
    check_skill_frontmatter,
    check_skills_directory,
    run_best_practice_checks,
)
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"


class TestCheckReadme:
    def test_passes_when_found(self):
        r = check_readme(FIXTURES / "good-plugin")
        assert r.passed and r.points == 3

    def test_fails_when_missing(self):
        r = check_readme(FIXTURES / "minimal-plugin")
        assert not r.passed and r.points == 0


class TestCheckSkillsDirectory:
    def test_passes_when_exists(self):
        r = check_skills_directory(FIXTURES / "good-plugin")
        assert r.passed and r.points == 3

    def test_passes_when_no_skills_field(self):
        r = check_skills_directory(FIXTURES / "minimal-plugin")
        assert r.passed and r.points == 0
        assert not r.applicable

    def test_fails_when_declared_but_missing(self):
        r = check_skills_directory(FIXTURES / "skills-missing-dir")
        assert not r.passed and r.points == 0
        assert "nonexistent-skills" in r.message

    def test_passes_when_manifest_unreadable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            r = check_skills_directory(Path(tmpdir))
            assert r.passed and r.points == 0
            assert not r.applicable


class TestCheckSkillFrontmatter:
    def test_passes_with_valid_frontmatter(self):
        r = check_skill_frontmatter(FIXTURES / "good-plugin")
        assert r.passed and r.points == 3

    def test_passes_when_no_skills_field(self):
        r = check_skill_frontmatter(FIXTURES / "minimal-plugin")
        assert r.passed and r.points == 0
        assert not r.applicable

    def test_fails_with_missing_frontmatter(self):
        r = check_skill_frontmatter(FIXTURES / "skills-no-frontmatter")
        assert not r.passed and r.points == 0

    def test_passes_when_skills_dir_missing(self):
        r = check_skill_frontmatter(FIXTURES / "skills-missing-dir")
        assert r.passed and r.points == 0
        assert not r.applicable

    def test_validates_standalone_agent_skill_frontmatter_and_directory_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "weather-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text(
                "---\nname: weather-skill # skill ID\ndescription: |\n  ---\n  Read weather safely.\n"
                'license: MIT\nmetadata: {version: "1.0"}\nallowed-tools: Read\ncompatibility: '
                + "a" * 500
                + "\n--- \n# Skill\n",
                encoding="utf-8",
            )
            result = check_skill_frontmatter(skill_dir)
            assert result.passed and result.points == 3

    @pytest.mark.parametrize(
        ("field", "expected_reason"),
        [
            ("license: [MIT]", "license must be a string"),
            ("compatibility: '  '", "compatibility must be a non-empty string"),
            ("compatibility: " + "a" * 501, "compatibility must be at most 500 characters"),
            ("metadata: {version: 1.0}", "metadata must map strings to strings"),
            ("metadata: {2: example}", "metadata must map strings to strings"),
            ("allowed-tools: [Read]", "allowed-tools must be a string"),
        ],
    )
    def test_validates_optional_fields_in_standalone_skills(self, tmp_path, field, expected_reason):
        skill_dir = tmp_path / "weather-skill"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text(
            f"---\nname: weather-skill\ndescription: Read weather safely.\n{field}\n---\n# Skill\n",
            encoding="utf-8",
        )
        result = check_skill_frontmatter(skill_dir)
        assert not result.passed
        assert [finding.rule_id for finding in result.findings] == ["SKILL_FRONTMATTER_INVALID"]
        assert expected_reason in result.findings[0].description

    def test_rejects_standalone_skill_name_that_does_not_match_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "weather-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text(
                "---\nname: WeatherSkill\ndescription: Read weather safely.\n---\n# Skill\n",
                encoding="utf-8",
            )
            result = check_skill_frontmatter(skill_dir)
            assert not result.passed
            assert "name must match" in result.message

    def test_bundled_skill_keeps_existing_frontmatter_compatibility(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / ".codex-plugin").mkdir()
            (root / ".codex-plugin" / "plugin.json").write_text(
                '{"name":"bundle","version":"1.0.0","skills":"skills"}', encoding="utf-8"
            )
            skill_dir = root / "skills" / "weather"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                "---\nname: weather-tool\ndescription: Read weather safely.\nallowed-tools: [Read]\n---\n# Skill\n",
                encoding="utf-8",
            )
            result = check_skill_frontmatter(root)
            assert result.passed and result.points == 3

    def test_standalone_skill_identity_finding_survives_full_scan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "weather-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text(
                "---\nname: WeatherSkill\ndescription: Read weather safely.\n---\n# Skill\n",
                encoding="utf-8",
            )
            result = scan_plugin(skill_dir)
            assert "skill" in result.ecosystems
            assert any(finding.rule_id == "SKILL_FRONTMATTER_INVALID" for finding in result.findings)

    @pytest.mark.parametrize(
        "metadata",
        [
            "extra: {<<: {note: example}}",
            "extra:\n  <<: {note: example}",
            "description: " + "a" * 1025,
            "name: weather-skill",
            "metadata: {owner: first, owner: second}",
            "extra: {1: first, 1: second}",
            "extra: {1: first, 0x1: second}",
            "extra: {!!seq key: value}",
            "extra: {!!map key: value}",
            "extra: {!!set key: value}",
            "extra: {!!int '': value}",
        ],
    )
    def test_rejects_unsupported_skill_metadata(self, tmp_path, metadata):
        skill_dir = tmp_path / "weather-skill"
        skill_dir.mkdir()
        frontmatter = f"name: weather-skill\n{metadata}\n"
        if not metadata.startswith("description:"):
            frontmatter += "description: Read weather safely.\n"
        (skill_dir / "SKILL.md").write_text(f"---\n{frontmatter}---\n# Skill\n", encoding="utf-8")

        result = check_skill_frontmatter(skill_dir)
        assert not result.passed
        assert result.findings[0].file_path == "SKILL.md"


class TestCheckNoEnvFiles:
    def test_passes_when_clean(self):
        r = check_no_env_files(FIXTURES / "good-plugin")
        assert r.passed and r.points == 3

    def test_fails_when_env_found(self):
        r = check_no_env_files(FIXTURES / "bad-plugin")
        assert not r.passed and r.points == 0


class TestCheckCodexignore:
    def test_passes_when_found(self):
        r = check_codexignore(FIXTURES / "good-plugin")
        assert r.passed and r.points == 3

    def test_fails_when_missing(self):
        r = check_codexignore(FIXTURES / "minimal-plugin")
        assert not r.passed and r.points == 0


class TestRunBestPracticeChecks:
    def test_good_plugin_gets_15(self):
        results = run_best_practice_checks(FIXTURES / "good-plugin")
        assert sum(c.points for c in results) == 15
        assert sum(c.max_points for c in results) == 15

    def test_minimal_plugin_gets_3(self):
        results = run_best_practice_checks(FIXTURES / "minimal-plugin")
        assert sum(c.points for c in results) == 3
        assert sum(c.max_points for c in results) == 9

    def test_bad_plugin_gets_0(self):
        results = run_best_practice_checks(FIXTURES / "bad-plugin")
        assert sum(c.points for c in results) == 0
        assert sum(c.max_points for c in results) == 9

    def test_returns_tuple_of_correct_length(self):
        results = run_best_practice_checks(FIXTURES / "good-plugin")
        assert isinstance(results, tuple)
        assert len(results) == 5


@pytest.mark.parametrize("skills", ["./", "./skills/../skills", ".//skills"])
def test_skills_directory_flags_paths_codex_ignores(tmp_path: Path, skills: str) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / "skills").mkdir()
    (tmp_path / "SKILL.md").write_text("---\nname: demo\ndescription: Demo skill.\n---\n", encoding="utf-8")
    (tmp_path / ".codex-plugin" / "plugin.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "skills": skills}), encoding="utf-8"
    )

    result = check_skills_directory(tmp_path)

    assert result.passed is False
    assert result.points == 0
    assert [finding.rule_id for finding in result.findings] == ["SKILLS_PATH_IGNORED_BY_CODEX"]

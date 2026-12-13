"""Tests for scanner engine and models."""

import tempfile
from pathlib import Path

from codex_plugin_scanner.models import (
    GRADE_LABELS,
    CategoryResult,
    CheckResult,
    ScanResult,
    build_severity_counts,
    get_grade,
)
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED_GOOD_PLUGIN_SCORE = 100


class TestGetGrade:
    def test_a_boundary(self):
        assert get_grade(90) == "A"
        assert get_grade(100) == "A"

    def test_b_boundary(self):
        assert get_grade(80) == "B"
        assert get_grade(89) == "B"

    def test_c_boundary(self):
        assert get_grade(70) == "C"
        assert get_grade(79) == "C"

    def test_d_boundary(self):
        assert get_grade(60) == "D"
        assert get_grade(69) == "D"

    def test_f(self):
        assert get_grade(0) == "F"
        assert get_grade(59) == "F"


class TestGradeLabels:
    def test_all_labels_present(self):
        assert GRADE_LABELS == {
            "A": "Excellent",
            "B": "Good",
            "C": "Acceptable",
            "D": "Needs Improvement",
            "F": "Failing",
        }


class TestModels:
    def test_check_result_immutable(self):
        cr = CheckResult(name="test", passed=True, points=5, max_points=5, message="ok")
        assert cr.passed is True
        assert hash(cr) is not None  # frozen dataclass is hashable

    def test_category_result(self):
        cr = CheckResult(name="t", passed=True, points=5, max_points=5, message="ok")
        cat = CategoryResult(name="Cat", checks=(cr,))
        assert cat.name == "Cat"
        assert len(cat.checks) == 1

    def test_scan_result(self):
        cr = CheckResult(name="t", passed=True, points=5, max_points=5, message="ok")
        cat = CategoryResult(name="Cat", checks=(cr,))
        sr = ScanResult(score=5, grade="F", categories=(cat,), timestamp="now", plugin_dir="/tmp")
        assert sr.score == 5
        assert sr.grade == "F"


class TestScanPlugin:
    def test_good_plugin_scores_expected(self):
        result = scan_plugin(FIXTURES / "good-plugin")
        assert result.score == EXPECTED_GOOD_PLUGIN_SCORE
        assert result.grade == "A"
        assert result.timestamp  # non-empty
        assert "good-plugin" in result.plugin_dir

    def test_bad_plugin_scores_below_60(self):
        result = scan_plugin(FIXTURES / "bad-plugin")
        assert result.score < 60
        assert result.grade == "F"

    def test_minimal_plugin_scores_73(self):
        result = scan_plugin(FIXTURES / "minimal-plugin")
        assert result.score == 73
        assert result.grade == "C"

    def test_empty_dir_uses_generic_profile(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = scan_plugin(tmpdir)
            assert result.score == 72
            assert result.scope == "repository"
            assert result.ecosystems == ("generic",)

    def test_mit_license_detected(self):
        result = scan_plugin(FIXTURES / "mit-license")
        sec_cat = next(c for c in result.categories if c.name == "Security")
        license_check = next(c for c in sec_cat.checks if c.name == "LICENSE found")
        assert license_check.passed

    def test_accepts_pathlib_and_string(self):
        r1 = scan_plugin(str(FIXTURES / "good-plugin"))
        r2 = scan_plugin(FIXTURES / "good-plugin")
        assert r1.score == r2.score

    def test_mixed_hosts_count_shared_findings_once(self, tmp_path):
        codex_manifest = tmp_path / ".codex-plugin" / "plugin.json"
        codex_manifest.parent.mkdir()
        manifest = '{"name":"shared-tools","description":"Shared scanner fixture","version":"1.0.0"}'
        codex_manifest.write_text(manifest, encoding="utf-8")
        (tmp_path / "gemini-extension.json").write_text(manifest, encoding="utf-8")
        for filename in ("first.js", "second.js"):
            (tmp_path / filename).write_text('export const total = eval("1 + 1");', encoding="utf-8")

        result = scan_plugin(tmp_path)

        assert result.ecosystems == ("codex", "gemini")
        findings = [finding for finding in result.findings if finding.rule_id == "DANGEROUS_DYNAMIC_EXECUTION"]
        assert len(findings) == 2
        assert {finding.file_path for finding in findings} == {"first.js", "second.js"}
        assert result.severity_counts == build_severity_counts(result.findings)
        assert (
            sum(
                finding.rule_id == "DANGEROUS_DYNAMIC_EXECUTION"
                for category in result.categories
                for check in category.checks
                for finding in check.findings
            )
            == 4
        )

    def test_returns_6_categories(self):
        result = scan_plugin(FIXTURES / "good-plugin")
        assert len(result.categories) == 7
        names = [c.name for c in result.categories]
        assert "Manifest Validation" in names
        assert "Security" in names
        assert "Operational Security" in names
        assert "Best Practices" in names
        assert "Marketplace" in names
        assert "Skill Security" in names
        assert "Code Quality" in names

    def test_nested_marketplaces_keep_findings_at_distinct_paths(self, tmp_path):
        marketplace_paths = {"alpha/.agents/plugins/marketplace.json", "beta/.agents/plugins/marketplace.json"}
        for relative_path in marketplace_paths:
            manifest = tmp_path / relative_path
            manifest.parent.mkdir(parents=True)
            manifest.write_text('{"plugins":[]}', encoding="utf-8")

        result = scan_plugin(tmp_path)

        assert {
            finding.file_path for finding in result.findings if finding.rule_id == "MARKETPLACE_NAME_MISSING"
        } == marketplace_paths

    def test_nested_marketplace_keeps_finding_when_path_cannot_resolve(self, tmp_path, monkeypatch):
        marketplace = tmp_path / "alpha"
        manifest = marketplace / ".agents/plugins/marketplace.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text('{"plugins":[]}', encoding="utf-8")
        (marketplace / "package.json").write_text("{}", encoding="utf-8")
        missing_config = marketplace / ".github/dependabot.yml"
        original_resolve = Path.resolve

        def resolve(path, *args, **kwargs):
            if path == missing_config:
                raise RuntimeError("Cannot resolve path")
            return original_resolve(path, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", resolve)

        result = scan_plugin(tmp_path)

        assert any(
            finding.rule_id == "DEPENDABOT_MISSING" and finding.file_path == "alpha/.github/dependabot.yml"
            for finding in result.findings
        )

    def test_nested_marketplaces_keep_lexical_paths_for_external_locations(self, tmp_path, monkeypatch):
        repo = tmp_path / "repo"
        paths = {"alpha/.github/dependabot.yml", "beta/.github/dependabot.yml"}
        external_paths = {}
        for relative_path in paths:
            marketplace = (repo / relative_path).parent.parent
            manifest = marketplace / ".agents/plugins/marketplace.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('{"plugins":[]}', encoding="utf-8")
            (marketplace / "package.json").write_text("{}", encoding="utf-8")
            external_paths[repo / relative_path] = tmp_path / relative_path
        original_resolve = Path.resolve

        def resolve(path, *args, **kwargs):
            if path in external_paths:
                return original_resolve(external_paths[path], *args, **kwargs)
            return original_resolve(path, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", resolve)

        result = scan_plugin(repo)

        assert paths <= {finding.file_path for finding in result.findings if finding.rule_id == "DEPENDABOT_MISSING"}

    def test_with_marketplace_plugin(self):
        result = scan_plugin(FIXTURES / "with-marketplace")
        mp_cat = next(c for c in result.categories if c.name == "Marketplace")
        assert sum(c.points for c in mp_cat.checks) == 15

    def test_marketplace_repo_scans_all_local_plugins(self):
        result = scan_plugin(FIXTURES / "multi-plugin-repo")

        assert result.scope == "repository"
        assert result.score < 100
        assert result.grade in {"A", "B", "C", "D", "F"}
        assert len(result.plugin_results) == 2
        assert {plugin.plugin_name for plugin in result.plugin_results} == {"alpha-plugin", "beta-plugin"}
        assert any(category.name.startswith("alpha-plugin · ") for category in result.categories)
        assert any(category.name.startswith("beta-plugin · ") for category in result.categories)
        assert any(category.name == "Repository Marketplace" for category in result.categories)
        assert any(skip.name == "remote-plugin" for skip in result.skipped_targets)

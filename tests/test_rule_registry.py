"""Tests for stable rule registry metadata."""

from pathlib import Path

from codex_plugin_scanner.rules import get_rule_safe_example, get_rule_spec, has_rule_spec, list_rule_specs


def test_registry_contains_current_rule_ids():
    specs = list_rule_specs()
    assert len(specs) >= 28
    assert has_rule_spec("HARDCODED_SECRET")
    assert has_rule_spec("MARKETPLACE_JSON_INVALID")


def test_get_rule_spec_returns_expected_metadata():
    spec = get_rule_spec("CODEXIGNORE_MISSING")
    assert spec is not None
    assert spec.fixable is True
    assert spec.category == "best-practices"


def test_registered_rules_have_specific_report_examples_and_published_guidance():
    docs = Path(__file__).resolve().parents[1] / "docs" / "rules"
    headings = (docs / "README.md").read_text(encoding="utf-8").splitlines()
    for spec in list_rule_specs():
        assert get_rule_safe_example(spec.rule_id) == spec.safe_example, spec.rule_id
        assert spec.safe_example and spec.dangerous_example
        assert "without reviewing its impact" not in spec.dangerous_example
        filename, _, anchor = spec.docs_url.rsplit("/", 1)[1].partition("#")
        if filename == "README.md":
            assert anchor == spec.docs_slug
            assert f"### {anchor}" in headings
        else:
            assert filename == f"{spec.docs_slug}.md"
            assert (docs / filename).is_file()

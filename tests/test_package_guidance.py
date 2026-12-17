"""Coverage examples belong to reports and must not change scoring."""

import json
from pathlib import Path

from codex_plugin_scanner.models import Finding, ScanResult, Severity
from codex_plugin_scanner.reporting import build_json_payload, format_markdown, format_sarif
from codex_plugin_scanner.rules import get_rule_docs_url, get_rule_safe_example, get_rule_spec


def test_package_finding_help_reaches_all_reports():
    finding = Finding(
        "KIMI_MCP_TRANSPORT_INVALID",
        Severity.MEDIUM,
        "kimi",
        "Ambiguous transport",
        "Choose one transport.",
        file_path="plugin.json",
    )
    result = ScanResult(90, "A", (), "2026-11-30T00:00:00Z", ".", findings=(finding,))
    explanation = build_json_payload(result)["findings"][0]["explanation"]
    assert "single transport" in explanation["safeExample"]
    assert "local command and a remote URL" in explanation["dangerousExample"]
    assert explanation["evidenceLocation"] == {"filePath": "plugin.json"}
    assert explanation["safeExample"] in format_markdown(result)
    rule = json.loads(format_sarif(result))["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["helpUri"] == explanation["docsUrl"]
    assert explanation["safeExample"] in rule["help"]["text"]


def test_aggregate_diagnostics_identify_review_area_without_fabricating_file_locations():
    for rule, area in (
        ("UNINSPECTED_PACKAGED_ARCHIVE", "archives in the release package"),
        ("PACKAGED_ARCHIVE_PATH", "bundled tar archives"),
        ("SCAN_RESOURCE_BUDGET_EXCEEDED", "package size and scan limits"),
        ("CISCO-SCANNER-UNAVAILABLE", "skill analyzer installation"),
        ("CISCO-MCP-SCANNER-UNAVAILABLE", "MCP analyzer installation"),
        ("CISCO-MCP-SCANNER-FAILED", "MCP analyzer run"),
    ):
        finding = Finding(rule, Severity.LOW, "security", "Incomplete", "Not checked.")
        result = ScanResult(80, "B", (), "2026-11-30T00:00:00Z", ".", findings=(finding,))
        entry = build_json_payload(result)["findings"][0]
        assert entry["filePath"] is None and entry["explanation"]["evidenceLocation"] == {}
        assert "Rerun the original plugin-scanner command" in entry["remediation"]
        assert area in entry["explanation"]["summary"] and area in format_markdown(result)
        row = json.loads(format_sarif(result))["runs"][0]["results"][0]
        assert "locations" not in row and area in row["message"]["text"]


def test_non_strict_marketplace_fix_identifies_the_destination():
    example = get_rule_safe_example("CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT")
    assert example and "from the marketplace entry to plugin.json" in example


def test_package_guidance_has_published_links_and_preserves_unknown_fallback():
    from codex_plugin_scanner.rules.package_guidance import PACKAGE_GUIDANCE

    docs = Path(__file__).resolve().parents[1] / "docs" / "rules"
    headings = (docs / "README.md").read_text(encoding="utf-8").splitlines()
    for rule_id, guide in PACKAGE_GUIDANCE.items():
        assert get_rule_spec(rule_id) is None
        assert get_rule_safe_example(rule_id) == guide.safe_example
        assert guide.safe_example and guide.dangerous_example != guide.safe_example
        page, _, anchor = get_rule_docs_url(rule_id).rsplit("/", 1)[1].partition("#")
        assert (docs / page).is_file()
        if page == "README.md":
            assert f"### {anchor}" in headings
    assert get_rule_safe_example("AGENT_PLUGINS_UNKNOWN_DIAGNOSTIC") is None
    assert get_rule_docs_url("AGENT_PLUGINS_UNKNOWN_DIAGNOSTIC").endswith("#external-rule")

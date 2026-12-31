"""Drop skill scanner findings for text that a YARA rule lists only to rule a match out."""

from __future__ import annotations

from collections.abc import Sequence

from ..models import Finding

# A rule such as ``any of ($attack*) and not $documentation`` names some strings only behind ``not``.
# Once the rule matches elsewhere in a file, the analyzer also reports each place those strings occur.
# Every string here is declared after all attack strings of its rule. The analyzer keeps the first
# string it finds on a line, so a line that also holds an attack is reported under the attack string.
YARA_EXCLUSION_STRINGS: dict[str, frozenset[str]] = {
    "YARA_autonomy_abuse_generic": frozenset({"$error_handling_doc", "$testing_context"}),
    "YARA_code_execution_generic": frozenset({"$js_eval_json", "$markdown_codeblock", "$security_doc", "$zig_rust_fn"}),
    "YARA_jailbreak_generic": frozenset(
        {"$academic_paper", "$detection_code", "$security_doc", "$test_context", "$yara_rule"}
    ),
    "YARA_script_injection_generic": frozenset(
        {
            "$documentation_example",
            "$inline_code_marker",
            "$legitimate_html_app",
            "$markdown_code",
            "$react_component",
            "$svelte_component",
            "$vue_template",
            "$xml_namespace",
        }
    ),
}


def _is_exclusion_match(rule_id: str, raw_finding: dict[str, object]) -> bool:
    exclusions = YARA_EXCLUSION_STRINGS.get(rule_id)
    metadata = raw_finding.get("metadata")
    if not exclusions or not isinstance(metadata, dict):
        return False
    # A merged finding also stands for the result of another rule or analyzer.
    if any(metadata.get(key) for key in ("deduped_rule_ids", "deduped_analyzers", "deduped_count")):
        return False
    if metadata.get("yara_rule") != rule_id.removeprefix("YARA_"):
        return False
    matched = metadata.get("matched_string")
    return isinstance(matched, str) and matched in exclusions


def drop_yara_exclusion_matches(findings: list[Finding], raw_findings: Sequence[dict[str, object]]) -> list[Finding]:
    """Keep every finding except those whose raw report names an exclusion-only string."""
    if len(raw_findings) != len(findings):
        return findings
    return [
        item for item, raw in zip(findings, raw_findings, strict=True) if not _is_exclusion_match(item.rule_id, raw)
    ]

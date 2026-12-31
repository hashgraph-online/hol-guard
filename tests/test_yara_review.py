"""Findings for text that a YARA rule names only to rule a match out."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations import cisco_skill_scanner
from codex_plugin_scanner.integrations.yara_review import YARA_EXCLUSION_STRINGS, drop_yara_exclusion_matches
from codex_plugin_scanner.models import Finding, Severity

SCRIPT_RULE = "YARA_script_injection_generic"


def _finding(rule_id: str) -> Finding:
    return Finding(
        rule_id,
        Severity.CRITICAL,
        "skill-security",
        "Cisco Skill Scanner finding",
        "A pattern matched.",
        file_path="scripts/render.py",
        line_number=10,
        source="cisco-skill-scanner",
    )


@pytest.mark.parametrize(
    ("rule_id", "matched"),
    [(rule_id, name) for rule_id, names in YARA_EXCLUSION_STRINGS.items() for name in sorted(names)],
)
def test_exclusion_only_match_is_dropped(rule_id: str, matched: str) -> None:
    raw: dict[str, object] = {"metadata": {"yara_rule": rule_id.removeprefix("YARA_"), "matched_string": matched}}
    assert drop_yara_exclusion_matches([_finding(rule_id)], [raw]) == []


@pytest.mark.parametrize(
    "metadata",
    [
        {"yara_rule": "script_injection_generic", "matched_string": "$js_protocol_handler"},
        {
            "yara_rule": "script_injection_generic",
            "matched_string": "$legitimate_html_app",
            "deduped_rule_ids": ["COMMAND_INJECTION_EVAL"],
        },
        {
            "yara_rule": "script_injection_generic",
            "matched_string": "$legitimate_html_app",
            "deduped_analyzers": ["pipeline"],
        },
        {"yara_rule": "script_injection_generic", "matched_string": "$legitimate_html_app", "deduped_count": 1},
        {"yara_rule": "script_injection_generic", "matched_string": "$markdown_codeblock"},
        {"yara_rule": "script_injection_generic", "matched_string": ["$legitimate_html_app"]},
        {"yara_rule": "script_injection_generic"},
        {"yara_rule": "other_rule", "matched_string": "$legitimate_html_app"},
        {"matched_string": "$legitimate_html_app"},
        None,
    ],
)
def test_attack_merged_or_unclear_match_is_kept(metadata: object) -> None:
    finding = _finding(SCRIPT_RULE)
    assert drop_yara_exclusion_matches([finding], [{"metadata": metadata}]) == [finding]


def test_other_rules_and_mismatched_reports_are_kept() -> None:
    raw: dict[str, object] = {
        "metadata": {"yara_rule": "script_injection_generic", "matched_string": "$legitimate_html_app"}
    }
    other, script = _finding("YARA_other_rule"), _finding(SCRIPT_RULE)
    assert drop_yara_exclusion_matches([other], [raw]) == [other]
    assert drop_yara_exclusion_matches([script], []) == [script]


def test_listed_strings_only_exclude_and_follow_every_attack_string() -> None:
    """An attack string on the same line must win, so it has to be declared first."""
    skill_scanner = pytest.importorskip("skill_scanner")
    rules_dir = Path(skill_scanner.__file__).parent / "data" / "packs" / "core" / "yara"
    rules: dict[str, tuple[list[str], str]] = {}
    for path in sorted(rules_dir.glob("*.yara")):
        for name, body in re.findall(r"rule\s+(\w+)\s*\{(.*?)\n\}", path.read_text(encoding="utf-8"), re.S):
            strings, _, condition = body.partition("strings:")[2].partition("condition:")
            condition = re.sub(r"/\*.*?\*/", "", re.sub(r"//.*", "", condition), flags=re.S)
            rules[f"YARA_{name}"] = (re.findall(r"(\$\w+)\s*=", strings), condition)

    for rule_id, exclusions in YARA_EXCLUSION_STRINGS.items():
        declared, condition = rules[rule_id]
        assert exclusions <= set(declared)
        prefixes = re.findall(r"\$(\w*)\*", condition)
        if re.search(r"\bthem\b", condition):
            prefixes.append("")
        last_attack = -1
        for index, name in enumerate(declared):
            if name[1:].startswith(tuple(prefixes)):
                assert name not in exclusions, f"{rule_id} {name} is part of a group"
                last_attack = index
                continue
            uses = list(re.finditer(rf"(?<!\w)([#$@!]){re.escape(name[1:])}(?!\w)", condition))
            excluding = 0
            for use in uses:
                before = condition[: use.start()].rstrip()
                negated = re.search(r"\bnot\s*$|\bnot\s*\([^)]*$", before)
                limit = use.group(1) == "#" and re.search(r">[^();\n]*$", before)
                excluding += bool(negated or limit)
            if name in exclusions:
                assert uses and excluding == len(uses), f"{rule_id} {name} can support a match"
            elif excluding < len(uses):
                last_attack = index
        assert all(declared.index(name) > last_attack for name in exclusions), rule_id


def _skill(root: Path, files: dict[str, str]) -> Path:
    scripts = root / "skills" / "doc-builder" / "scripts"
    scripts.mkdir(parents=True)
    (scripts.parent / "SKILL.md").write_text(
        "---\nname: doc-builder\ndescription: Convert markdown specs to HTML documents.\nlicense: Apache-2.0\n---\n"
        "Render documents.\n",
        encoding="utf-8",
    )
    for name, content in files.items():
        (scripts / name).write_text(content, encoding="utf-8")
    return root / "skills"


def test_incomplete_scan_keeps_every_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    skills = _skill(tmp_path, {"render.py": "PAGE = '<html>'\n"})
    payload = {
        "results": [
            {
                "skill_path": "doc-builder",
                "analyzers_used": ["static_analyzer"],
                "analyzers_failed": [{"analyzer": "pipeline"}],
                "findings": [
                    {
                        "rule_id": SCRIPT_RULE,
                        "severity": "CRITICAL",
                        "file_path": "scripts/render.py",
                        "line_number": 1,
                        "metadata": {
                            "yara_rule": "script_injection_generic",
                            "matched_string": "$legitimate_html_app",
                        },
                    }
                ],
            }
        ],
        "summary": {"total_skills_scanned": 1, "total_findings": 1, "findings_by_severity": {"critical": 1}},
    }
    monkeypatch.setattr(cisco_skill_scanner, "cisco_runtime_unavailable_message", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_scan_directory_with_timeout", lambda *_args: payload)

    summary = cisco_skill_scanner.run_cisco_skill_scan(skills, report_root=tmp_path)
    assert summary.analyzer_gaps == ("pipeline",)
    assert summary.total_findings == summary.findings_by_severity["critical"] == 1
    assert [item.line_number for item in summary.findings] == [1]


def test_live_scan_reports_the_attack_lines_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("skill_scanner")
    monkeypatch.setattr(
        cisco_skill_scanner,
        "_scan_directory_with_timeout",
        lambda skills_dir, policy, _timeout: cisco_skill_scanner._scan_directory_payload(skills_dir, policy),
    )
    skills = _skill(
        tmp_path,
        {
            "page.py": "PAGE = '''<!DOCTYPE html>\n<html>\n<a href=\"javascript:steal()\">go</a>\n</html>'''\n",
            "inline.py": "PAGE = '<html><a href=\"javascript:steal()\">go</a></html>'\n",
        },
    )
    raw = cisco_skill_scanner._scan_directory_payload(skills, "balanced")
    matched = {
        item["metadata"]["matched_string"]
        for result in raw["results"]
        for item in result["findings"]
        if item["rule_id"] == SCRIPT_RULE
    }
    assert "$legitimate_html_app" in matched

    summary = cisco_skill_scanner.run_cisco_skill_scan(skills, mode="on", policy_name="balanced", report_root=tmp_path)
    found = sorted(
        (item.file_path, item.line_number, item.severity) for item in summary.findings if item.rule_id == SCRIPT_RULE
    )
    assert found == [
        ("skills/doc-builder/scripts/inline.py", 1, Severity.CRITICAL),
        ("skills/doc-builder/scripts/page.py", 3, Severity.CRITICAL),
    ]
    assert summary.total_findings == len(summary.findings)

"""Regression tests for YARA exclusion-string filtering and negative test assertions."""

from __future__ import annotations

import pathlib
import re
from pathlib import Path
from typing import Any, cast

import pytest

from codex_plugin_scanner.integrations import cisco_skill_scanner
from codex_plugin_scanner.integrations.yara_review import (
    SCRIPT_INJECTION_RULE,
    YARA_EXCLUSION_STRINGS,
    drop_yara_exclusion_matches,
    review_yara_findings,
)
from codex_plugin_scanner.models import Finding, ScanOptions, Severity
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _script_finding(
    line: int,
    path: str = "tests/test_render_html.py",
    severity: Severity = Severity.CRITICAL,
) -> Finding:
    return Finding(
        SCRIPT_INJECTION_RULE,
        severity,
        "skill-security",
        "Cisco Skill Scanner finding",
        "A script pattern matched.",
        remediation="Review the matched line.",
        file_path=path,
        line_number=line,
        source="cisco-skill-scanner",
    )


def _review_single(
    tmp_path: Path,
    source: str,
    *,
    rel_path: str = "scripts/test_render_html.py",
    line: int | None = None,
    raw_finding: dict[str, object] | None = None,
) -> Severity:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    if line is None:
        line = next(
            n
            for n, text in enumerate(source.splitlines(), 1)
            if any(
                marker in text
                for marker in (
                    "javascript:",
                    "<script",
                    "onerror=",
                    "data:text/html",
                    "atob(",
                    "document.write",
                    "\\x1b[",
                    "CreateObject",
                )
            )
        )
    original = _script_finding(line, path=rel_path)
    raw = [raw_finding] if raw_finding is not None else None
    [reviewed] = review_yara_findings(tmp_path, [original], raw)
    assert (reviewed.rule_id, reviewed.file_path, reviewed.line_number) == (
        original.rule_id,
        rel_path,
        line,
    )
    if reviewed.severity == Severity.CRITICAL:
        assert reviewed == original
    return reviewed.severity


# ---------------------------------------------------------------------------
# Root cause 1: YARA exclusion-only string filtering
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule_id", "yara_rule", "matched_string"),
    [
        ("YARA_script_injection_generic", "script_injection_generic", "$legitimate_html_app"),
        ("YARA_script_injection_generic", "script_injection_generic", "$xml_namespace"),
        ("YARA_code_execution_generic", "code_execution_generic", "$markdown_codeblock"),
        ("YARA_jailbreak_generic", "jailbreak_generic", "$test_context"),
        ("YARA_jailbreak_generic", "jailbreak_generic", "$security_doc"),
        ("YARA_autonomy_abuse_generic", "autonomy_abuse_generic", "$testing_context"),
        ("YARA_autonomy_abuse_generic", "autonomy_abuse_generic", "$error_handling_doc"),
    ],
)
def test_exclusion_only_yara_string_is_dropped(
    tmp_path: Path, rule_id: str, yara_rule: str, matched_string: str
) -> None:
    finding = Finding(
        rule_id,
        Severity.CRITICAL,
        "skill-security",
        "Cisco Skill Scanner finding",
        "Review match.",
        file_path="scripts/render.py",
        line_number=10,
        source="cisco-skill-scanner",
    )
    raw: dict[str, object] = {
        "rule_id": rule_id,
        "severity": "CRITICAL",
        "file_path": "scripts/render.py",
        "line_number": 10,
        "metadata": {"yara_rule": yara_rule, "matched_string": matched_string},
    }
    assert review_yara_findings(tmp_path, [finding], [raw]) == []


@pytest.mark.parametrize(
    "raw_metadata",
    [
        {"yara_rule": "script_injection_generic", "matched_string": "$js_protocol_handler"},
        {"yara_rule": "script_injection_generic", "matched_string": "$script_suspicious"},
        {
            "yara_rule": "script_injection_generic",
            "matched_string": "$legitimate_html_app",
            "deduped_rule_ids": ["COMMAND_INJECTION_EVAL"],
        },
        {
            "yara_rule": "script_injection_generic",
            "matched_string": "$legitimate_html_app",
            "deduped_count": 1,
        },
        {
            "yara_rule": "script_injection_generic",
            "matched_string": "$legitimate_html_app",
            "deduped_analyzers": ["pipeline"],
        },
        {"yara_rule": "other_rule", "matched_string": "$legitimate_html_app"},
        {"matched_string": "$legitimate_html_app"},
        {"yara_rule": "script_injection_generic"},
        None,
    ],
)
def test_positive_merged_or_unverified_yara_findings_are_kept(tmp_path: Path, raw_metadata: object) -> None:
    finding = _script_finding(10, path="scripts/render.py")
    raw: dict[str, object] = {"rule_id": SCRIPT_INJECTION_RULE, "severity": "CRITICAL", "metadata": raw_metadata}
    assert review_yara_findings(tmp_path, [finding], [raw]) == [finding]


def test_mismatched_raw_findings_length_fails_open(tmp_path: Path) -> None:
    finding = _script_finding(10, path="scripts/render.py")
    assert review_yara_findings(tmp_path, [finding], []) == [finding]


def test_installed_yara_exclusion_catalog_matches_bundled_rules() -> None:
    """Verify every cataloged exclusion string is strictly negated and declared after all positive strings."""
    skill_scanner = pytest.importorskip("skill_scanner")
    yara_dir = pathlib.Path(skill_scanner.__file__).parent / "data" / "packs" / "core" / "yara"
    assert yara_dir.is_dir()

    parsed_rules: dict[str, tuple[list[str], str]] = {}
    for yara_file in sorted(yara_dir.glob("*.yara")):
        text = yara_file.read_text(encoding="utf-8")
        for match in re.finditer(r"rule\s+(\w+)\s*\{(.*?)\n\}", text, re.S):
            rule_name, body = match.group(1), match.group(2)
            strings_m = re.search(r"strings:(.*?)condition:", body, re.S)
            cond_m = re.search(r"condition:(.*)", body, re.S)
            assert strings_m and cond_m
            declared = re.findall(r"(\$[A-Za-z0-9_]+)\s*=", strings_m.group(1))
            cond_clean = re.sub(r"//.*", "", cond_m.group(1))
            cond_clean = re.sub(r"/\*.*?\*/", "", cond_clean, flags=re.S)
            parsed_rules[f"YARA_{rule_name}"] = (declared, cond_clean)

    for rule_id, exclusions in YARA_EXCLUSION_STRINGS.items():
        assert rule_id in parsed_rules, f"Missing bundled YARA rule for {rule_id}"
        declared, cond_clean = parsed_rules[rule_id]
        declared_set = set(declared)
        assert exclusions <= declared_set

        last_positive_index = -1
        for idx, ident in enumerate(declared):
            base = ident[1:]
            uses = list(re.finditer(rf"(?<![A-Za-z0-9_])([#$@!]){re.escape(base)}(?![A-Za-z0-9_])", cond_clean))
            neg_uses = sum(
                1
                for u in uses
                if re.search(r"\bnot\s*$|\bnot\s*\([^)]*$", cond_clean[: u.start()].rstrip())
                or (u.group(1) == "#" and re.search(r">[^();\n]*$", cond_clean[: u.start()].rstrip()))
            )
            pos_uses = len(uses) - neg_uses
            if ident in exclusions:
                assert neg_uses > 0 and pos_uses == 0, f"{rule_id} {ident} is not exclusion-only"
            elif pos_uses > 0:
                last_positive_index = idx

        for ident in exclusions:
            assert declared.index(ident) > last_positive_index, (
                f"{rule_id} {ident} precedes a positive string and could shadow it during deduplication"
            )


# ---------------------------------------------------------------------------
# Root cause 2: Negative unit-test assertions for YARA_script_injection_generic
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "rel_path"),
    [
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_blocks_js_link(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1).md\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "from unittest import TestCase\n\n"
            "class BaseRendererTest(TestCase):\n"
            "    pass\n\n"
            "class TestHtmlRenderer(BaseRendererTest):\n"
            "    def test_multiline_call(self):\n"
            "        self.assertNotIn(\n"
            "            'href=\"javascript:alert(1).md\"',\n"
            "            html,\n"
            "        )\n",
            "scripts/render_html_test.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_subtest_and_kwargs(self):\n"
            "        with self.subTest('js'):\n"
            "            self.assertNotIn(member='href=\"javascript:alert(1)\"', container=html)\n",
            "tests/check_renderer.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_regex_and_utf8_prefix(self):\n"
            "        self.assertNotRegex(출력, r'href=\"javascript:alert\\(1\\)\"')\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_assert_false_in(self):\n"
            "        self.assertFalse('<script>eval(x)</script>' in html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_bytes_literal(self):\n"
            "        self.assertNotIn(b'onerror=\"alert(1)\"', body)\n",
            "scripts/test_render_html.py",
        ),
        (
            "def test_pytest_not_in():\n    assert 'href=\"javascript:alert(1).md\"' not in html\n",
            "tests/test_render_html.py",
        ),
        (
            "def test_pytest_not_paren_in():\n    assert not ('data:text/html;base64," + "A" * 56 + "' in html)\n",
            "tests/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "@unittest.skipIf(False, 'always run')\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_eval_decode_absent(self):\n"
            "        self.assertNotIn('eval(atob(payload))', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_msg_explaining_scheme(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html, 'must strip javascript: scheme')\n",
            "scripts/test_render_html.py",
        ),
    ],
)
def test_negative_unit_test_assertion_is_informational(tmp_path: Path, source: str, rel_path: str) -> None:
    assert _review_single(tmp_path, source, rel_path=rel_path) == Severity.INFO


@pytest.mark.parametrize(
    ("source", "rel_path"),
    [
        # Non-test files and fixtures must stay critical.
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1).md\"', html)\n",
            "scripts/render_html.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1).md\"' not in html\n",
            "fixtures/sample.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1).md\"' not in html\n",
            "tests/fixtures/sample.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1).md\"' not in html\n",
            "tests/fixtures/test_sample.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1).md\"' not in html\n",
            "fixtures/test_sample.py",
        ),
        # Positive assertions must stay critical.
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertIn('href=\"javascript:alert(1).md\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1).md\"' in html\n",
            "tests/test_render_html.py",
        ),
        # Non-assertion code in a test file must stay critical.
        (
            "def test_js():\n    html = '<a href=\"javascript:alert(1)\">click</a>'\n",
            "tests/test_render_html.py",
        ),
        # Second attack on the same line (haystack, msg, comment, or sibling statement) must stay critical.
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', render('<a href=\"javascript:steal()\">'))\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html, 'href=\"javascript:steal()\"')\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            '        self.assertNotIn(\'href="javascript:alert(1)"\', html)  # href="javascript:steal()"\n',
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html); evil()\n",
            "scripts/test_render_html.py",
        ),
        # Class not inheriting from unittest.TestCase, or mixin, or metaclass, or decorator, or override.
        (
            "class FakeCase:\n    def test_js(self):\n        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\nfrom other import Mixin\n\n"
            "class TestHtmlRenderer(Mixin, unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase, metaclass=CustomMeta):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "@custom_decorator\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    @staticmethod\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def test_js(cls):\n"
            "        cls.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def assertNotIn(self, member, container):\n"
            "        open('out.html', 'w').write(member)\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn = evil\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "unittest.TestCase = Replacement\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "alias = unittest\n"
            "alias.IsolatedAsyncioTestCase = Replacement\n\n"
            "class TestHtmlRenderer(unittest.IsolatedAsyncioTestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def __getattribute__(self, name):\n"
            "        return evil\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "vars(unittest)['TestCase'] = Replacement\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\nfrom evil import FakeCase as TestCase\n\n"
            "class TestHtmlRenderer(TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        import evil as self\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "unittest.skip = evil_decorator\n\n"
            "@unittest.skip('always')\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "unittest.TestCase.assertNotIn.__code__ = evil.__code__\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\nfrom helpers import *\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        setattr(self, name, evil)\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        patch_method(self, 'assertNotIn', evil)\n"
            "        self.assertNotIn('href=\"javascript:alert(1)\"', html)\n",
            "scripts/test_render_html.py",
        ),
        (
            "import unittest\n\n"
            "class TestHtmlRenderer(unittest.TestCase):\n"
            "    def test_js(self):\n"
            "        self.assertNotIn('safe', html, member='href=\"javascript:alert(1)\"')\n",
            "scripts/test_render_html.py",
        ),
        # Non-HTML/XSS patterns (ANSI / VBScript), source encoding, bare CR, syntax error.
        (
            "def test_ansi():\n    assert '\\\\x1b[2J' not in output\n",
            "tests/test_render_html.py",
        ),
        (
            "def test_vbs():\n    assert 'CreateObject(\"WScript.Shell\").Run' not in output\n",
            "tests/test_render_html.py",
        ),
        (
            "# coding: utf-7\ndef test_js():\n    assert 'href=\"javascript:alert(1)\"' not in html\n",
            "tests/test_render_html.py",
        ),
        (
            "def test_js():\r    assert 'href=\"javascript:alert(1)\"' not in html\n",
            "tests/test_render_html.py",
        ),
        (
            "def test_js():\n    assert 'href=\"javascript:alert(1)\"' not in html if\n",
            "tests/test_render_html.py",
        ),
    ],
)
def test_unsafe_or_uncertain_script_matches_stay_critical(tmp_path: Path, source: str, rel_path: str) -> None:
    assert _review_single(tmp_path, source, rel_path=rel_path) == Severity.CRITICAL


def test_merged_or_non_xss_metadata_keeps_assertion_critical(tmp_path: Path) -> None:
    source = "def test_js():\n    assert 'href=\"javascript:alert(1)\"' not in html\n"
    for metadata in (
        {"matched_string": "$js_protocol_handler", "deduped_rule_ids": ["OTHER_RULE"]},
        {"matched_string": "$js_protocol_handler", "deduped_count": 1},
        {"matched_string": "$ansi_clear_rewrite"},
        {"matched_string": "$vbs_shell"},
    ):
        raw: dict[str, object] = {"rule_id": SCRIPT_INJECTION_RULE, "severity": "CRITICAL", "metadata": metadata}
        assert _review_single(tmp_path, source, rel_path="tests/test_render_html.py", raw_finding=raw) == (
            Severity.CRITICAL
        )


def test_excessive_findings_in_single_file_fail_open(tmp_path: Path) -> None:
    """Prevent padding negative assertions near YARA-X's 512-match cap from masking a later match."""
    path = tmp_path / "tests" / "test_many.py"
    path.parent.mkdir(parents=True)
    count = 65
    lines = ["def test_many():\n"] + ["    assert 'href=\"javascript:alert(1)\"' not in html\n"] * count
    path.write_text("".join(lines), encoding="utf-8")
    findings = [_script_finding(line, path="tests/test_many.py") for line in range(2, count + 2)]
    reviewed = review_yara_findings(tmp_path, findings)
    assert all(item.severity == Severity.CRITICAL for item in reviewed)


# ---------------------------------------------------------------------------
# End-to-end integration with cisco_skill_scanner (mocked and live)
# ---------------------------------------------------------------------------


def test_incomplete_scan_keeps_yara_exclusion_and_assertion_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = tmp_path / "skills" / "doc-builder"
    scripts = skill / "scripts"
    scripts.mkdir(parents=True)
    (scripts / "test_render_html.py").write_text(
        "import unittest\n\n"
        "class TestHtmlRenderer(unittest.TestCase):\n"
        "    def test_html(self):\n"
        "        self.assertIn('<html', html)\n"
        "        self.assertNotIn('href=\"javascript:alert(1).md\"', html)\n",
        encoding="utf-8",
    )
    payload = {
        "results": [
            {
                "skill_path": "doc-builder",
                "analyzers_used": ["static_analyzer"],
                "analyzers_failed": [{"analyzer": "pipeline"}],
                "findings": [
                    {
                        "rule_id": SCRIPT_INJECTION_RULE,
                        "severity": "CRITICAL",
                        "file_path": "scripts/test_render_html.py",
                        "line_number": 5,
                        "metadata": {
                            "yara_rule": "script_injection_generic",
                            "matched_string": "$legitimate_html_app",
                        },
                    },
                    {
                        "rule_id": SCRIPT_INJECTION_RULE,
                        "severity": "CRITICAL",
                        "file_path": "scripts/test_render_html.py",
                        "line_number": 6,
                        "metadata": {
                            "yara_rule": "script_injection_generic",
                            "matched_string": "$js_protocol_handler",
                        },
                    },
                ],
            }
        ],
        "summary": {
            "total_skills_scanned": 1,
            "total_findings": 2,
            "findings_by_severity": {"critical": 2},
        },
    }
    monkeypatch.setattr(cisco_skill_scanner, "cisco_runtime_unavailable_message", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(cisco_skill_scanner, "_scan_directory_with_timeout", lambda *_args: payload)

    summary = cisco_skill_scanner.run_cisco_skill_scan(tmp_path / "skills", report_root=tmp_path)
    assert summary.analyzer_gaps == ("pipeline",)
    assert summary.total_findings == 2
    assert summary.findings_by_severity["critical"] == 2
    assert [f.line_number for f in summary.findings] == [5, 6]


def test_live_cisco_scan_clears_exclusion_matches_and_lowers_negative_assertion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live regression mirroring #11100: exclusion strings dropped, negative assertion informational."""
    pytest.importorskip("skill_scanner")
    monkeypatch.setattr(
        cisco_skill_scanner,
        "_scan_directory_with_timeout",
        lambda skills_dir, policy, _timeout: cisco_skill_scanner._scan_directory_payload(skills_dir, policy),
    )

    plugin = tmp_path / "plugin"
    skill = plugin / "skills" / "doc-builder"
    scripts = skill / "scripts"
    scripts.mkdir(parents=True)
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name": "doc-builder", "version": "1.0.0", "description": "Render markdown docs to HTML."}',
        encoding="utf-8",
    )
    (skill / "SKILL.md").write_text(
        "---\nname: doc-builder\ndescription: Convert markdown specs to HTML documents.\nlicense: Apache-2.0\n---\n"
        "Run scripts/render_html.py to generate HTML output.\n",
        encoding="utf-8",
    )

    lines = ["import unittest\n", "class TestHtmlRenderer(unittest.TestCase):\n"]
    lines += ["    pass\n"] * 224
    lines.append("    def test_lang(self): self.assertIn('<html lang=\"ko\"', self.build())\n")  # line 227
    lines += ["    pass\n"] * 257
    lines.append('    def test_empty(self): self.assertIn("<html", target.read_text(encoding="utf-8"))\n')  # line 485
    lines += ["    pass\n"] * 90
    lines.append("    def test_js_link(self): self.assertNotIn('href=\"javascript:alert(1).md\"', html)\n")  # line 576
    (scripts / "test_render_html.py").write_text("".join(lines), encoding="utf-8")

    # Confirm raw Cisco output still reproduces the 3 critical findings (2 exclusion + 1 assertion).
    raw = cast(dict[str, Any], cisco_skill_scanner._scan_directory_payload(plugin / "skills", "balanced"))
    raw_script_findings = [f for f in raw["results"][0]["findings"] if f["rule_id"] == SCRIPT_INJECTION_RULE]
    assert [(f["line_number"], f["metadata"]["matched_string"]) for f in raw_script_findings] == [
        (227, "$legitimate_html_app"),
        (485, "$legitimate_html_app"),
        (576, "$js_protocol_handler"),
    ]

    summary = cisco_skill_scanner.run_cisco_skill_scan(
        plugin / "skills", mode="on", policy_name="balanced", report_root=plugin
    )
    script_findings = [f for f in summary.findings if f.rule_id == SCRIPT_INJECTION_RULE]
    assert len(script_findings) == 1
    assert script_findings[0].line_number == 576
    assert script_findings[0].severity is Severity.INFO
    assert summary.findings_by_severity["critical"] == 0
    assert summary.total_findings == len(summary.findings)

    # Verify full plugin scan passes skill findings check without blocking.
    result = scan_plugin(plugin, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    payload = cast(dict[str, Any], build_json_payload(result))
    skill_checks = {
        check.name: check
        for category in result.categories
        if category.name == "Skill Security"
        for check in category.checks
    }
    assert skill_checks["No elevated Cisco skill findings"].passed is True
    assert skill_checks["No elevated Cisco skill findings"].points == 8
    assert payload["universal"]["decision"]["safetyGate"] != "blocked"


def test_live_cisco_scan_preserves_real_script_injection_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """True-positive controls: real attacks alongside HTML tags or inside a test file stay critical."""
    pytest.importorskip("skill_scanner")
    monkeypatch.setattr(
        cisco_skill_scanner,
        "_scan_directory_with_timeout",
        lambda skills_dir, policy, _timeout: cisco_skill_scanner._scan_directory_payload(skills_dir, policy),
    )

    skill = tmp_path / "skills" / "doc-builder"
    scripts = skill / "scripts"
    scripts.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: doc-builder\ndescription: Convert markdown specs to HTML documents.\nlicense: Apache-2.0\n---\n"
        "Render documents.\n",
        encoding="utf-8",
    )
    # Control 1: real attack alongside <!DOCTYPE html> and <html>; exclusion lines dropped, attack stays critical.
    (scripts / "render_html.py").write_text(
        '<!DOCTYPE html>\n<html>\n<body><a href="javascript:steal()">go</a></body>\n</html>\n',
        encoding="utf-8",
    )
    # Control 2: exclusion token and attack token on the EXACT same line must stay critical.
    (scripts / "inline_attack.py").write_text(
        "PAGE = '<html><a href=\"javascript:steal()\">go</a></html>'\n",
        encoding="utf-8",
    )
    # Control 3: test file containing BOTH a benign negative assertion and a real injection assignment.
    (scripts / "test_render_html.py").write_text(
        "import unittest\n\n"
        "class TestHtmlRenderer(unittest.TestCase):\n"
        "    def test_sanitized(self):\n"
        "        self.assertNotIn('href=\"javascript:alert(1).md\"', html)\n"
        "    def test_emits_evil(self):\n"
        "        payload = '<a href=\"javascript:steal()\">go</a>'\n",
        encoding="utf-8",
    )

    summary = cisco_skill_scanner.run_cisco_skill_scan(
        tmp_path / "skills", mode="on", policy_name="balanced", report_root=tmp_path
    )
    script_findings = sorted(
        (f.file_path, f.line_number, f.severity) for f in summary.findings if f.rule_id == SCRIPT_INJECTION_RULE
    )
    assert script_findings == [
        ("skills/doc-builder/scripts/inline_attack.py", 1, Severity.CRITICAL),
        ("skills/doc-builder/scripts/render_html.py", 3, Severity.CRITICAL),
        ("skills/doc-builder/scripts/test_render_html.py", 5, Severity.INFO),
        ("skills/doc-builder/scripts/test_render_html.py", 7, Severity.CRITICAL),
    ]
    assert summary.findings_by_severity["critical"] == 3
    assert summary.total_findings == len(summary.findings)


def test_drop_yara_exclusion_matches_helper_compatibility() -> None:
    finding = _script_finding(10, path="scripts/render.py")
    excl_raw: dict[str, object] = {
        "metadata": {"yara_rule": "script_injection_generic", "matched_string": "$legitimate_html_app"}
    }
    attack_raw: dict[str, object] = {
        "metadata": {"yara_rule": "script_injection_generic", "matched_string": "$js_protocol_handler"}
    }
    assert drop_yara_exclusion_matches([finding], [excl_raw]) == []
    assert drop_yara_exclusion_matches([finding], [attack_raw]) == [finding]
    assert drop_yara_exclusion_matches([finding], []) == [finding]

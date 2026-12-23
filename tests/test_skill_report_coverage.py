"""Coverage and privacy checks for directory-level and per-skill analyzer output."""

import pytest

from codex_plugin_scanner.integrations.cisco_skill_scanner import run_cisco_skill_scan
from codex_plugin_scanner.models import ScanOptions, Severity
from codex_plugin_scanner.scanner import scan_plugin


def install_report(monkeypatch, payload):
    integration = "codex_plugin_scanner.integrations.cisco_skill_scanner"
    monkeypatch.setattr(f"{integration}._validate_skill_scanner_import", lambda: None)
    monkeypatch.setattr(f"{integration}._scan_directory_with_timeout", lambda *_args: payload)


def scan_report(tmp_path, monkeypatch, payload):
    (tmp_path / "SKILL.md").write_text("---\nname: demo\ndescription: Example\n---\nGuide", encoding="utf-8")
    install_report(monkeypatch, payload)
    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    checks = next(category.checks for category in result.categories if category.name == "Skill Security")
    check = next(check for check in checks if check.name == "No elevated Cisco skill findings")
    assert "private-marker" not in repr(result)
    return check, result.integrations[0]


@pytest.mark.parametrize("failed", [False, True])
def test_cross_skill_findings_survive_partial_scans(tmp_path, monkeypatch, failed):
    failures = [{"analyzer": "pipeline", "error": "private-marker"}] if failed else []
    payload = {
        "summary": {"total_skills_scanned": 2, "total_findings": 1},
        "results": [{"findings": [], "analyzers_failed": failures}, {"findings": []}],
        "cross_skill_findings": [{"severity": "HIGH", "rule_id": "private-marker", "description": "private-marker"}],
    }
    check, integration = scan_report(tmp_path, monkeypatch, payload)
    assert not check.passed
    assert check.completed is not failed
    assert [finding.severity for finding in check.findings] == [Severity.HIGH]
    assert integration.findings_count == 1
    assert integration.metadata.get("analyzer_gaps") == ("pipeline" if failed else None)


def test_per_skill_failures_do_not_pass_as_clean(tmp_path, monkeypatch):
    payload = {
        "summary": {"total_skills_scanned": 1, "total_findings": 0},
        "results": [{"findings": [], "analyzers_failed": [{"analyzer": "private-marker"}]}],
    }
    check, integration = scan_report(tmp_path, monkeypatch, payload)
    assert not check.completed and not check.passed
    assert integration.metadata["analyzer_gaps"] == "unknown-analyzer"


@pytest.mark.parametrize(
    ("level", "fields"),
    [
        ("report", {"status": "timed_out"}),
        ("report", {"failed_analyzers": ["private-marker"]}),
        ("summary", {"status": "partial"}),
        ("summary", {"skills_skipped": [None]}),
        ("summary", {"findings_by_severity": {"critical": 1}}),
        ("summary", {"findings_by_severity": {"high": False}}),
        ("skill", {"status": "private-marker"}),
        ("skill", {"status": "completed", "completed": False}),
    ],
)
def test_matching_totals_cannot_clear_analyzer_gaps(tmp_path, monkeypatch, level, fields):
    summary = {"total_skills_scanned": 1, "total_findings": 0}
    skill = {"findings": []}
    report = {"summary": summary, "results": [skill]}
    {"report": report, "summary": summary, "skill": skill}[level].update(fields)
    install_report(monkeypatch, report)
    (tmp_path / "SKILL.md").write_text("---\nname: demo\ndescription: Example\n---\nGuide", encoding="utf-8")
    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="off"))
    checks = next(category.checks for category in result.categories if category.name == "Skill Security")
    for name in ("Skills analyzable", "No elevated Cisco skill findings"):
        check = next(item for item in checks if item.name == name)
        assert not check.completed and not check.passed and check.points == 0
    assert "private-marker" not in repr(result)


def test_severity_conflict_keeps_observed_counts_and_finding(tmp_path, monkeypatch):
    report = {
        "summary": {"total_skills_scanned": 1, "total_findings": 1, "findings_by_severity": {"low": 1}},
        "results": [{"findings": [{"severity": "HIGH", "line_number": -1}]}],
    }
    install_report(monkeypatch, report)
    summary = run_cisco_skill_scan(tmp_path, mode="on")
    assert summary.analyzer_gaps == ("invalid-report-counts",)
    assert summary.findings_by_severity["high"] == 1
    assert summary.findings_by_severity["low"] == 0
    assert summary.findings[0].line_number is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"results": []},
        {"results": [{"findings": [None]}]},
        {"results": [{"findings": [], "findings_count": 1}]},
        {"cross_skill_findings": "private-marker"},
        {"cross_skill_findings": [{"severity": "private-marker"}]},
        {"summary": {"total_skills_scanned": 1, "total_findings": 1}},
    ],
)
def test_inconsistent_reports_are_incomplete(tmp_path, monkeypatch, overrides):
    payload = {
        "summary": {"total_skills_scanned": 1, "total_findings": 0},
        "results": [{"findings": []}],
        **overrides,
    }
    check, integration = scan_report(tmp_path, monkeypatch, payload)
    assert not check.completed and not check.passed
    assert integration.metadata["analyzer_gaps"]


@pytest.mark.parametrize("source", ["skill", "directory"])
def test_malformed_sibling_does_not_hide_high_finding(tmp_path, monkeypatch, source):
    findings = [None, {"severity": "HIGH", "description": "private-marker"}]
    payload = {
        "summary": {"total_skills_scanned": 1, "total_findings": 2},
        "results": [{"findings": findings if source == "skill" else []}],
        "cross_skill_findings": findings if source == "directory" else [],
    }
    check, integration = scan_report(tmp_path, monkeypatch, payload)
    assert not check.completed and not check.passed
    assert [item.severity for item in check.findings] == [Severity.HIGH]
    assert integration.findings_count == 1
    assert integration.metadata["analyzer_gaps"] == "invalid-report-counts"


def test_directory_finding_locations_stay_within_scan_root(tmp_path, monkeypatch):
    root = tmp_path / "skills"
    child = root / "alpha"
    child.mkdir(parents=True)
    (child / "SKILL.md").touch()
    (tmp_path / "private-marker").touch()
    paths = ["alpha/SKILL.md", "../private-marker", "missing", None]
    payload = {
        "summary": {"total_skills_scanned": 1, "total_findings": len(paths)},
        "results": [{"findings": []}],
        "cross_skill_findings": [{"severity": "HIGH", "file_path": path} for path in paths],
    }
    install_report(monkeypatch, payload)
    report = run_cisco_skill_scan(root, mode="on", report_root=tmp_path)
    assert [item.file_path for item in report.findings] == ["skills/alpha/SKILL.md", None, None, None]


def test_directory_report_from_installed_scanner(tmp_path, monkeypatch):
    vendor = pytest.importorskip("skill_scanner.core.models")
    report = vendor.Report()
    failed = [{"analyzer": "static_analyzer", "error": "private-marker"}]
    report.add_scan_result(vendor.ScanResult("first", "first", analyzers_failed=failed))
    report.add_scan_result(vendor.ScanResult("second", "second"))
    finding = vendor.Finding(
        "sample", "sample", vendor.ThreatCategory.POLICY_VIOLATION, vendor.Severity.HIGH, "private-marker", "example"
    )
    report.add_cross_skill_findings([finding])
    check, integration = scan_report(tmp_path, monkeypatch, report.to_dict())
    assert not check.completed and not check.passed
    assert [item.severity for item in check.findings] == [Severity.HIGH]
    assert integration.metadata["analyzer_gaps"] == "static_analyzer"

"""Required skill scans should direct maintainers to restore coverage."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.skill_security import run_skill_security_checks
from codex_plugin_scanner.cli_parser import _build_parser
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus, _build_unavailable_summary
from codex_plugin_scanner.models import ScanOptions

FIXTURES = Path(__file__).parent / "fixtures"


def test_skill_scan_help_names_the_optional_extra(capsys):
    parser = _build_parser("plugin-scanner", program_mode="scanner")
    with pytest.raises(SystemExit) as result:
        parser.parse_args(["scan", "--help"])
    assert result.value.code == 0
    assert "optionalhol-guard[cisco]extra" in "".join(capsys.readouterr().out.split())


@pytest.mark.parametrize(
    ("status", "advice"),
    [
        (CiscoIntegrationStatus.UNAVAILABLE, "hol-guard[cisco]"),
        (CiscoIntegrationStatus.TIMED_OUT, "time limit"),
        (CiscoIntegrationStatus.FAILED, "analyzer error"),
    ],
)
def test_required_skill_scan_keeps_the_analyzer_enabled_on_retry(monkeypatch, status, advice):
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.skill_security.run_cisco_skill_scan",
        lambda *args, **kwargs: _build_unavailable_summary("Scan incomplete", status=status),
    )
    checks = run_skill_security_checks(FIXTURES / "good-plugin", ScanOptions(cisco_skill_scan="on"))
    availability = next(check for check in checks if check.name == "Cisco skill scan completed")
    assert not availability.passed and availability.points == 0
    (finding,) = availability.findings
    assert finding.rule_id == "CISCO-SCANNER-UNAVAILABLE"
    assert advice in finding.remediation
    assert "--cisco-skill-scan on" in finding.remediation
    assert "disable" not in finding.remediation.lower()

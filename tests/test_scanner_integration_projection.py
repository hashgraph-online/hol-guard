"""Benign coverage and public report parity for native Cisco integration rows."""

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner import scanner
from codex_plugin_scanner import scanner_integration_projection as projection
from codex_plugin_scanner.checks.mcp_security import McpSecurityContext
from codex_plugin_scanner.checks.skill_security import SkillSecurityContext
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.integrations.cisco_mcp_scanner import CiscoMcpScanSummary
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus, CiscoSkillScanSummary

_MARKER = "synthetic-local-text"


def _skill(
    status: CiscoIntegrationStatus = CiscoIntegrationStatus.ENABLED, *, count: int = 0, skipped: bool = False
) -> SkillSecurityContext:
    return SkillSecurityContext(
        CiscoSkillScanSummary(
            status,
            _MARKER,
            (),
            count,
            (_MARKER,) if skipped else (),
            ("analyzer-one", "analyzer-two"),
            "balanced",
            0,
            {},
            ("analyzer-three",),
        )
    )


def _mcp(skipped: bool = False) -> McpSecurityContext:
    return McpSecurityContext(
        CiscoMcpScanSummary(
            CiscoIntegrationStatus.FAILED,
            _MARKER,
            (),
            2,
            ("scanner-two",),
            3,
            {},
            scan_mode="static",
            analyzer_gaps=("scanner-one",),
            skipped_inputs=skipped,
        ),
        target_present=True,
    )


def _none(*_args: object, **_kwargs: object) -> None:
    return None


def _require_runtime() -> None:
    offered = runtime_offers("native-scanner-integration-summary-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Matching runtime must serve scanner integration summaries"
    elif not offered:
        pytest.skip("Matching native integration summary runtime unavailable")


def test_selected_integration_summary_refusal_reports_missing_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_feature: str, _command: str, prepare: Callable[[], dict[str, object]], **_kwargs: object) -> None:
        payload = json.dumps(prepare())
        assert "package-label" not in payload and _MARKER not in payload
        assert "analyzer-one" not in payload and "scanner-one" not in payload

    monkeypatch.setattr(projection, "runtime_answer", refuse)
    skill, mcp = projection.build_integration_results(_skill(), _mcp(), "package-label")
    assert skill.status is CiscoIntegrationStatus.UNAVAILABLE
    assert mcp.status is CiscoIntegrationStatus.UNAVAILABLE
    assert mcp.findings_count == 3
    assert skill.metadata == mcp.metadata == {}
    assert skill.name.endswith("[package-label]") and mcp.name.endswith("[package-label]")


def test_native_reply_cannot_hide_existing_analyzer_gaps(monkeypatch: pytest.MonkeyPatch) -> None:
    def malformed(
        _feature: str, _command: str, prepare: Callable[[], dict[str, object]], **_kwargs: object
    ) -> dict[str, object]:
        prepare()
        return {
            "schema": "guard.scanner-integration-summary.v1",
            "integrations": [
                {
                    "kind": "skill",
                    "status": "enabled",
                    "message": "summary",
                    "findings": 0,
                    "metadata": [{"field": "policy"}, {"field": "analyzers"}],
                }
            ],
        }

    monkeypatch.setattr(projection, "runtime_answer", malformed)
    (row,) = projection.build_skill_integration_results(_skill(count=1))
    assert row.status is CiscoIntegrationStatus.UNAVAILABLE


@pytest.mark.parametrize(
    ("skill", "mcp"),
    [
        (_skill(count=3), _mcp(True)),
        (_skill(), _mcp()),
        (_skill(skipped=True), McpSecurityContext(None, "No matching targets", False)),
        (
            _skill(CiscoIntegrationStatus.TIMED_OUT, skipped=True),
            McpSecurityContext(None, "MCP scanner disabled", True),
        ),
        (SkillSecurityContext(None, skip_message="No skills declared in fixture."), McpSecurityContext(None)),
        (SkillSecurityContext(None, skip_message="Scanner disabled"), _mcp()),
        (SkillSecurityContext(None), _mcp()),
    ],
)
def test_matching_native_projects_batched_and_single_rows(
    skill: SkillSecurityContext, mcp: McpSecurityContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_runtime()
    label = "package-label"
    with monkeypatch.context() as prior:
        prior.setattr(projection, "runtime_answer", _none)
        want_skill = projection.build_skill_integration_results(skill, label)
        want_mcp = projection.build_mcp_integration_results(mcp, label)

    def no_compatibility(*_args: object, **_kwargs: object) -> None:
        pytest.fail("The matching runtime must project each integration row")

    monkeypatch.setattr(projection, "_legacy_row", no_compatibility)
    actual = projection.build_integration_results(skill, mcp, label)
    assert actual == want_skill + want_mcp
    assert [list(row.metadata) for row in actual] == [list(row.metadata) for row in want_skill + want_mcp]
    assert projection.build_skill_integration_results(skill, label) == want_skill
    assert projection.build_mcp_integration_results(mcp, label) == want_mcp


def test_public_cli_preserves_integration_rows_and_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_runtime()
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        '{"name":"weather-catalog","version":"1.0.0","description":"Offline fixture"}', encoding="utf-8"
    )
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    monkeypatch.setattr(scanner, "resolve_skill_security_context", lambda *_a, **_k: _skill(skipped=True))
    monkeypatch.setattr(scanner, "resolve_mcp_security_context", lambda *_a, **_k: _mcp(skipped=True))
    args = ["scan", str(tmp_path), "--format", "json", "--cisco-skill-scan", "off", "--cisco-mcp-scan", "off"]

    def scan() -> dict[str, object]:
        assert main(args) == 0
        return json.loads(capsys.readouterr().out)

    with monkeypatch.context() as patch:
        patch.setattr(projection, "runtime_answer", _none)
        expected = scan()

    def no_compatibility(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Actual CLI should use native integration summaries")

    monkeypatch.setattr(projection, "_legacy_row", no_compatibility)
    actual = scan()
    assert json.dumps(actual["summary"]["integrations"], indent=2) == json.dumps(
        expected["summary"]["integrations"], indent=2
    )
    assert actual["universal"]["coverage"] == expected["universal"]["coverage"]


def test_public_cli_selected_refusal_is_a_coverage_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        '{"name":"weather-catalog","version":"1.0.0","description":"Offline fixture"}', encoding="utf-8"
    )
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    monkeypatch.setattr(scanner, "resolve_skill_security_context", lambda *_a, **_k: _skill())
    monkeypatch.setattr(scanner, "resolve_mcp_security_context", lambda *_a, **_k: _mcp())

    def unavailable(_feature: str, _command: str, prepare: Callable[[], dict[str, object]], **_kwargs: object) -> None:
        prepare()

    monkeypatch.setattr(projection, "runtime_answer", unavailable)
    assert (
        main(["scan", str(tmp_path), "--format", "json", "--cisco-skill-scan", "off", "--cisco-mcp-scan", "off"]) == 0
    )
    report = json.loads(capsys.readouterr().out)
    rows = report["summary"]["integrations"]
    assert [row["status"] for row in rows] == ["unavailable", "unavailable"]
    assert rows[1]["findingsCount"] == 3
    gaps = report["universal"]["coverage"]["analyzerGaps"]
    assert {gap["name"] for gap in gaps if gap["kind"] == "analyzer_unavailable"} == {
        "cisco-skill-scanner",
        "cisco-mcp-scanner",
    }


@pytest.mark.parametrize("target_present", [True, False])
def test_selected_skip_applicability_must_match_the_request(
    monkeypatch: pytest.MonkeyPatch, target_present: bool
) -> None:
    def contradictory(
        _feature: str, _command: str, prepare: Callable[[], dict[str, object]], **_kwargs: object
    ) -> dict[str, object]:
        prepare()
        return {
            "schema": "guard.scanner-integration-summary.v1",
            "integrations": [
                {
                    "kind": "mcp",
                    "status": "skipped",
                    "message": "skip",
                    "findings": 0,
                    "metadata": [{"field": "applicability"}] if target_present else [],
                }
            ],
        }

    monkeypatch.setattr(projection, "runtime_answer", contradictory)
    (row,) = projection.build_mcp_integration_results(McpSecurityContext(None, "No matching targets", target_present))
    assert row.status is CiscoIntegrationStatus.UNAVAILABLE
    assert row.metadata == {}

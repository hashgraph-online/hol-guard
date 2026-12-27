"""Byte parity and failure atomicity for the offline SARIF projection."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from codex_plugin_scanner import (
    action_scan_reports,
    reporting,
)
from codex_plugin_scanner import (
    sarif_projection as bridge,
)
from codex_plugin_scanner.action_report_native import NativeActionReportError
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import Finding, ScanResult, Severity


def _fixture(path: Path) -> ScanResult:
    late = Finding(
        "late",
        Severity.INFO,
        "category",
        "early info",
        "description",
        file_path="résumé.js",
    )
    winner = replace(
        late,
        severity=Severity.CRITICAL,
        title="later critical",
        line_number=-1,
        source="cisco-fixture",
    )
    tied = replace(winner, title="equal-rank later", line_number=0, source="native")
    rows = (
        late,
        replace(late, rule_id="first-high", severity=Severity.HIGH),
        replace(
            late,
            rule_id="medium",
            severity=Severity.MEDIUM,
            file_path=None,
            line_number=7,
        ),
        winner,
        tied,
        replace(late, rule_id="low", severity=Severity.LOW, file_path="", category=""),
    )
    return ScanResult(100, "A", (), "2026-01-01T00:00:00Z", str(path), findings=rows)


def _legacy_bytes(result: ScanResult, monkeypatch: pytest.MonkeyPatch) -> str:
    with monkeypatch.context() as isolated:
        isolated.setattr(bridge, "runtime_answer", lambda *_args, **_kwargs: None)
        return reporting.format_sarif(result)


def test_sarif_legacy_exact_output_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scan = _fixture(tmp_path)
    run = json.loads(_legacy_bytes(scan, monkeypatch))["runs"][0]
    assert [row["ruleId"] for row in run["results"]] == [
        "late",
        "late",
        "first-high",
        "medium",
        "low",
        "late",
    ]
    assert [row["level"] for row in run["results"]] == [
        "error",
        "error",
        "error",
        "warning",
        "note",
        "note",
    ]
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"] == {"startLine": -1}
    assert "region" not in run["results"][1]["locations"][0]["physicalLocation"]
    assert "locations" not in run["results"][3]
    rules = run["tool"]["driver"]["rules"]
    assert rules[0]["name"] == "later critical"
    assert rules[0]["properties"]["tags"] == ["category", "cisco-fixture"]
    assert rules[0]["properties"]["precision"] == "medium"


def test_native_sarif_matches_legacy_across_frames(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not runtime_offers("native-scanner-sarif-projection-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching SARIF projection runtime required")
        pytest.skip("matching SARIF projection runtime not installed")
    scan = _fixture(tmp_path)
    expected = _legacy_bytes(scan, monkeypatch)
    monkeypatch.setattr(bridge, "_MAX_ROWS", 2)
    actual = bridge.runtime_answer
    calls = []

    def request(feature, command, make, **kwargs):
        def checked():
            body = make()
            assert set(body) == {"schema", "rows", "prior_winners"}
            wire = json.dumps(body)
            assert all(
                secret not in wire
                for secret in (
                    "résumé.js",
                    "later critical",
                    "cisco-fixture",
                    "description",
                )
            )
            calls.append(body)
            return body

        return actual(feature, command, checked, **kwargs)

    monkeypatch.setattr(bridge, "runtime_answer", request)

    def no_fallback(_findings):
        pytest.fail("matching native runtime must not use legacy projection")

    monkeypatch.setattr(reporting, "_legacy_sarif_rows", no_fallback)
    assert reporting.format_sarif(scan) == expected
    assert len(calls) == 3 and calls[1]["prior_winners"] == [(0, 1, 0)]


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {"schema": "guard.scanner-sarif-projection.v1", "buckets": [], "winners": []},
    ],
)
def test_later_native_failure_keeps_action_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: dict[str, object] | None
) -> None:
    scan = _fixture(tmp_path)
    sidecar = tmp_path / "universal.json"
    sidecar.write_text("retained", encoding="utf-8")
    monkeypatch.setattr(bridge, "_MAX_ROWS", 1)
    monkeypatch.setattr(action_scan_reports, "_project_findings", lambda *_a, **_k: ((), scan.findings))
    count = 0

    def request(_feature, _command, make, **_kwargs):
        nonlocal count
        make()
        count += 1
        if count == 1:
            return {
                "schema": "guard.scanner-sarif-projection.v1",
                "buckets": [[], [], [], [], [[0, 0, 0, 1]]],
                "winners": [[0, 1, 0]],
            }
        return bad

    monkeypatch.setattr(bridge, "runtime_answer", request)
    with pytest.raises(NativeActionReportError, match="no SARIF report was written"):
        action_scan_reports.prepare_action_scan_reports(
            scan,
            output_format="sarif",
            profile="default",
            policy_pass=True,
            raw_score=100,
            release_baseline=None,
            workspace=str(tmp_path),
            include_annotations=False,
            universal_output=str(sidecar),
        )
    assert count == 2
    assert sidecar.read_text(encoding="utf-8") == "retained"


@pytest.mark.parametrize("surface", ["cli_file", "cli_stdout", "action"])
def test_public_sarif_refusal_is_atomic(
    surface: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from codex_plugin_scanner import _scanner_commands, action_runner, cli

    fixture = tmp_path / "fixture-plugin"
    (fixture / ".codex-plugin").mkdir(parents=True)
    (fixture / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture-plugin","version":"1.0.0","description":"Fixture"}',
        encoding="utf-8",
    )
    scan = _fixture(fixture)
    primary = tmp_path / "previous.sarif"
    sidecar = tmp_path / "previous.json"
    primary.write_text("prior SARIF", encoding="utf-8")
    sidecar.write_text("prior JSON", encoding="utf-8")
    monkeypatch.setattr(bridge, "_MAX_ROWS", 1)
    attempts = 0

    def refuse(_feature, _command, make, **_options):
        nonlocal attempts
        request = make()
        attempts += 1
        if attempts > 1:
            return None
        assert request["rows"] == [(0, 0, 1, False, True, False)]
        return {
            "schema": "guard.scanner-sarif-projection.v1",
            "buckets": [[], [], [], [], [[0, 0, 0, 1]]],
            "winners": [[0, 1, 0]],
        }

    monkeypatch.setattr(bridge, "runtime_answer", refuse)
    if surface == "action":
        original = action_runner._scan_with_policy

        def patch_action(*args, **kwargs):
            raw, result, *rest = original(*args, **kwargs)
            return (
                replace(raw, findings=scan.findings),
                replace(result, findings=scan.findings),
                *rest,
            )

        monkeypatch.setattr(action_runner, "_scan_with_policy", patch_action)
        monkeypatch.setattr(
            action_scan_reports,
            "_project_findings",
            lambda *_a, **_k: ((), scan.findings),
        )
        for key, value in {
            "MODE": "scan",
            "PLUGIN_DIR": str(fixture),
            "FORMAT": "sarif",
            "OUTPUT": str(primary),
            "UNIVERSAL_OUTPUT": str(sidecar),
            "ONLINE": "false",
            "PUBLISH_HINT": "false",
            "REPORT_TO_HOL": "false",
            "SUBMISSION_ENABLED": "false",
            "WRITE_STEP_SUMMARY": "false",
            "CISCO_SCAN": "off",
            "CISCO_MCP_SCAN": "off",
            "GITHUB_OUTPUT": str(tmp_path / "outputs.txt"),
            "GITHUB_EVENT_PATH": "",
        }.items():
            monkeypatch.setenv(key, value)
        assert action_runner.main() == 2
        assert "report_path=" in (tmp_path / "outputs.txt").read_text(encoding="utf-8")
    else:
        scan_original = _scanner_commands._scan_with_policy

        def patch_cli(*args, **kwargs):
            raw, result, *rest = scan_original(*args, **kwargs)
            return (
                replace(raw, findings=scan.findings),
                replace(result, findings=scan.findings),
                *rest,
            )

        monkeypatch.setattr(_scanner_commands, "_scan_with_policy", patch_cli)
        options = ["--output", str(primary)] if surface == "cli_file" else []
        assert cli.main([str(fixture), "--format", "sarif", *options]) == 2
    std = capsys.readouterr()
    assert "no SARIF report was written" in std.err
    assert "Report written" not in std.out and "schemastore" not in std.out
    assert attempts == 2
    assert primary.read_text(encoding="utf-8") == "prior SARIF"
    assert sidecar.read_text(encoding="utf-8") == "prior JSON"


def test_report_stop_does_not_render_legacy_sarif(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "native_process_stop_requested", lambda: True)
    with pytest.raises(bridge.NativeSarifProjectionError, match="no SARIF report was written"):
        reporting.format_sarif(_fixture(tmp_path))

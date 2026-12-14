"""Offline parity and Action failure atomicity for native PR comment facts."""

from __future__ import annotations

import os
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from codex_plugin_scanner import action_runner, github_reporting
from codex_plugin_scanner import pr_comment_projection as bridge
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import Finding, ScanResult, Severity


def _scan(path: Path) -> ScanResult:
    low = Finding(
        "fixture-b",
        Severity.LOW,
        "fixture",
        "low [example]",
        "description",
        "example remediation",
        "#fixture",
        0,
    )
    high = replace(
        low,
        rule_id="fixture-a",
        severity=Severity.HIGH,
        file_path="",
        title="high *example*",
        remediation="first [repair]",
    )
    same = replace(high, title="equal-sort later", remediation="not the first")
    return ScanResult(
        94,
        "A",
        (),
        "2026-12-01T00:00:00Z",
        str(path),
        findings=(low, replace(high, remediation=None), high, same),
        severity_counts={"low": 4, "high": 13},
    )


def _verify() -> dict[str, object]:
    return {
        "verify_pass": True,
        "cases": [
            None,
            {"name": "a [safe] name", "passed": False, "message": "a *message*"},
            12,
            {"name": None, "passed": "truthy", "component": "agent"},
        ],
    }


def test_native_comments_match_supported_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not runtime_offers("native-scanner-pr-comment-projection-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching PR comment projection runtime required")
        pytest.skip("matching PR comment projection runtime not installed")
    actual = bridge.runtime_answer
    requests = []

    def observe(feature, command, make, **options):
        def build():
            wire = make()
            requests.append(wire)
            rendered = repr(wire)
            assert all(
                raw not in rendered
                for raw in ("fixture-a", "#fixture", "first [repair]", "a *message*", "equal-sort later")
            )
            return wire

        return actual(feature, command, build, **options)

    monkeypatch.setattr(bridge, "_MAX_ROWS", 2)
    for style in ("detailed", "concise", "other"):
        for limit in (0, 2, -1, -(2**80), 2**80):
            kwargs = {
                "style": style,
                "max_findings_to_render": limit,
                "listing_hint_repository": "example-owner/example-repo",
            }
            scan = _scan(tmp_path)
            now = datetime(2026, 12, 2, tzinfo=timezone.utc)
            with monkeypatch.context() as before:
                before.setattr(bridge, "runtime_answer", lambda *args, **options: None)
                expected_scan = github_reporting.build_scan_pr_comment_body(
                    result=scan, profile="default", policy_pass=False, now=now, **kwargs
                )
                expected_verify = github_reporting.build_verify_pr_comment_body(
                    verification_payload=_verify(), **kwargs
                )
            monkeypatch.setattr(bridge, "runtime_answer", observe)
            actual_scan = github_reporting.build_scan_pr_comment_body(
                result=scan, profile="default", policy_pass=False, now=now, **kwargs
            )
            actual_verify = github_reporting.build_verify_pr_comment_body(verification_payload=_verify(), **kwargs)
            assert actual_scan == expected_scan
            assert actual_verify == expected_verify
    assert any(req["op"] == "scan" and req["frame"]["start"] == 2 for req in requests)
    assert any(req["op"] == "verify" and req["frame"]["start"] == 2 for req in requests)


@pytest.mark.parametrize("mode", ["scan", "verify"])
def test_selected_comment_refusal_does_not_publish_or_write(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plugin = tmp_path / "fixture-plugin"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture-plugin","version":"1.0.0","description":"Fixture"}', encoding="utf-8"
    )
    report = tmp_path / "report.json"
    sidecar = tmp_path / "sidecar.json"
    outputs = tmp_path / "outputs.txt"
    summary = tmp_path / "summary.md"
    event = tmp_path / "event.json"
    event.write_text('{"pull_request":{"number":42}}', encoding="utf-8")
    for path in (report, sidecar, outputs, summary):
        path.write_text("preexisting output", encoding="utf-8")
    for key, value in {
        "MODE": mode,
        "PLUGIN_DIR": str(plugin),
        "FORMAT": "json",
        "OUTPUT": str(report),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "ONLINE": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "true",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_TOKEN": "fixture-token-not-a-secret",
        "GITHUB_REPOSITORY": "example-owner/example-repo",
        "PR_COMMENT_MODE": "always",
    }.items():
        monkeypatch.setenv(key, value)

    attempts = 0

    def refuse(_feature, _command, build, **_options):
        nonlocal attempts
        attempts += 1
        request = build()
        assert isinstance(request, dict)
        if mode == "scan" and attempts == 1:
            frame = request["frame"]
            return {
                "schema": "guard.scanner-pr-comment-projection.v1",
                "pass": frame["pass"],
                "state": {"severity": 2, "remediation": [3, 1, 1, 0, 0]},
                "rows": [[0, 2]],
                "empty": False,
                "omitted": frame["total"] > frame["limit"],
                "age": [3, 13],
            }
        return None

    def cannot_publish(*_args, **_kwargs):
        pytest.fail("no GitHub update is allowed when selecting a comment failed")

    if mode == "scan":
        monkeypatch.setenv("PR_COMMENT_STYLE", "detailed")
        monkeypatch.setattr(bridge, "_MAX_ROWS", 1)
        scan = _scan(plugin)
        original = action_runner._scan_with_policy

        def replace_scan(*args, **kwargs):
            raw, result, *rest = original(*args, **kwargs)
            return replace(raw, findings=scan.findings), replace(result, findings=scan.findings), *rest

        monkeypatch.setattr(action_runner, "_scan_with_policy", replace_scan)

        def precompute(*_args, **options):
            options["stage_sidecar"]('{"precomputed":true}')
            return "{}", scan.findings

        monkeypatch.setattr(action_runner, "prepare_action_scan_reports", precompute)
    monkeypatch.setattr(bridge, "runtime_answer", refuse)
    monkeypatch.setattr(action_runner, "upsert_pr_comment", cannot_publish)
    assert action_runner.main() == 2
    assert attempts == (2 if mode == "scan" else 1)
    state = capsys.readouterr()
    assert "Native pull request comment projection unavailable." in state.err
    assert "Report written" not in state.out
    for existing in (report, sidecar, outputs, summary):
        assert existing.read_text(encoding="utf-8") == "preexisting output"

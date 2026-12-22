"""Unavailable required DSH validation must not become a passing scanner gate."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import argparse
import io
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import _scanner_commands, action_runner
from codex_plugin_scanner import deepseek_harness_native as native
from codex_plugin_scanner.checks.deepseek_harness import (
    DSH_VALIDATION_UNAVAILABLE,
    dsh_validation_unavailable,
    run_deepseek_harness_checks,
)
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard.cli import commands_dispatch_local, commands_preflight, commands_router
from codex_plugin_scanner.guard.schemas import consumer_mode, release_scan
from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    Finding,
    RequiredScanEvidenceUnavailableError,
    ScanResult,
    Severity,
    build_severity_counts,
)


def _incomplete_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScanResult:
    package = NormalizedPackage(
        ecosystem=Ecosystem.DEEPSEEK_HARNESS,
        package_kind="cordis-plugin",
        root_path=tmp_path,
        raw_manifest={"name": "fixture", "version": "1.2.3", "dsh": {"bundle": {"patch": "patch.yml"}}},
    )

    def unavailable(_feature: str, _command: str, request: Callable[[], str], **_kwargs: object) -> None:
        request()
        return None

    monkeypatch.setattr(native, "runtime_answer", unavailable)
    checks = run_deepseek_harness_checks(package)
    assert all(not check.completed and not check.findings for check in checks)
    # A high score, no observed finding, and otherwise passing policy cannot
    # establish safety of the four checks the selected native helper did not run.
    return ScanResult(
        score=99,
        grade="A",
        categories=(CategoryResult("DeepSeek Harness Plugin", checks),),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir=str(tmp_path),
        severity_counts=build_severity_counts(()),
    )


def test_unavailable_check_gate_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _incomplete_scan(tmp_path, monkeypatch)
    assert dsh_validation_unavailable(result)
    repository = ScanResult(
        score=99,
        grade="A",
        categories=(),
        timestamp=result.timestamp,
        plugin_dir=result.plugin_dir,
        scope="repository",
        plugin_results=(result,),
    )
    assert dsh_validation_unavailable(repository)

    optional = CheckResult("Optional analyzer", False, 0, 5, "not run", completed=False)
    completed = CheckResult("DSH bundle paths", False, 0, 5, "completed negative")
    clean = ScanResult(
        score=99,
        grade="A",
        categories=(CategoryResult("Other", (optional, completed)),),
        timestamp=result.timestamp,
        plugin_dir=result.plugin_dir,
    )
    assert not dsh_validation_unavailable(clean)


@pytest.mark.parametrize("mode", ["scan", "lint", "submit"])
def test_cli_unavailable_dsh_cannot_emit_an_eligible_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    result = _incomplete_scan(tmp_path, monkeypatch)
    # Simulate suppressions/rematerialization losing the checks in the visible
    # result; the raw scan remains authoritative for completeness.
    visible = ScanResult(99, "A", (), result.timestamp, result.plugin_dir)
    monkeypatch.setattr(
        _scanner_commands,
        "_scan_with_policy",
        lambda *_args: (result, visible, "default", SimpleNamespace(policy_pass=True), 99, None, None),
    )

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("incomplete scan attempted report, verification or artifact")

    for name in ("_format_scan_json", "verify_plugin", "build_quality_artifact", "write_quality_artifact"):
        monkeypatch.setattr(_scanner_commands, name, unexpected)
    output = tmp_path / "report.json"
    output.write_text("previous report", encoding="utf-8")
    args = argparse.Namespace(
        plugin_dir=str(tmp_path),
        json=True,
        format="json",
        list_rules=False,
        explain=None,
        fix=False,
        output=str(output),
        min_score=0,
        fail_on_severity="none",
    )
    assert getattr(_scanner_commands, f"run_{mode}")(args) == 2
    capture = capsys.readouterr()
    assert "Native DeepSeek Harness validation unavailable" in capture.err
    assert not capture.out
    assert output.read_text(encoding="utf-8") == "previous report"


@pytest.mark.parametrize("mode", ["scan", "lint", "submit"])
def test_action_unavailable_dsh_withholds_every_publish_and_submission_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    result = _incomplete_scan(tmp_path, monkeypatch)
    visible = ScanResult(99, "A", (), result.timestamp, result.plugin_dir)
    monkeypatch.setattr(
        action_runner,
        "_scan_with_policy",
        lambda *_args: (result, visible, "default", SimpleNamespace(policy_pass=True), 99, None, None),
    )
    report = tmp_path / "report.json"
    registry = tmp_path / "registry.json"
    sidecar = tmp_path / "sidecar.json"
    outputs = tmp_path / "outputs.txt"
    summary = tmp_path / "summary.md"
    event = tmp_path / "event.json"
    for path in (report, registry, sidecar):
        path.write_text("previous artifact", encoding="utf-8")
    event.write_text('{"repository":{"full_name":"example-org/example","private":false},"pull_request":{"number":1}}')
    for name, value in {
        "MODE": mode,
        "PLUGIN_DIR": str(tmp_path),
        "FORMAT": "json",
        "OUTPUT": str(report),
        "REGISTRY_PAYLOAD_OUTPUT": str(registry),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_REPOSITORY": "example-org/example",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_RUN_ID": "123",
        "GITHUB_TOKEN": "fixture-no-network",
        "REPORT_TO_HOL": "true",
        "SUBMISSION_ENABLED": "true",
        "SUBMISSION_SCORE_THRESHOLD": "0",
        "PR_COMMENT": "always",
        "PUBLISH_HINT": "true",
        "WRITE_STEP_SUMMARY": "true",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "ONLINE": "false",
        "MIN_SCORE": "0",
        "FAIL_ON": "none",
        "UPLOAD_SARIF": "false",
    }.items():
        monkeypatch.setenv(name, value)

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("incomplete scan attempted a publication, report, verification or artifact")

    for name in (
        "publish_ci_report",
        "resolve_submission_metadata",
        "build_submission_payload",
        "find_existing_submission_issue",
        "create_submission_issue",
        "upsert_pr_comment",
        "prepare_action_scan_reports",
        "verify_plugin",
        "build_quality_artifact",
        "write_quality_artifact",
    ):
        monkeypatch.setattr(action_runner, name, unexpected)
    assert action_runner.main() == 2
    capture = capsys.readouterr()
    assert "Native DeepSeek Harness validation unavailable" in capture.err
    for path in (report, registry, sidecar):
        assert path.read_text(encoding="utf-8") == "previous artifact"
    lines = outputs.read_text(encoding="utf-8").splitlines()
    for line in (
        "score=",
        "grade=",
        "max_severity=",
        "policy_pass=false",
        "report_path=",
        "registry_payload_path=",
        "submission_eligible=false",
        "submission_performed=false",
        "action_exit_code=2",
    ):
        assert line in lines
    written_summary = summary.read_text(encoding="utf-8")
    assert "Scan incomplete: Native DeepSeek Harness validation unavailable" in written_summary
    assert "Max severity:" not in written_summary and "No findings detected." not in written_summary
    assert "### Publish on HOL Plugins" not in written_summary


def test_guard_consumer_and_measured_release_refuse_required_incomplete_dsh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _incomplete_scan(tmp_path, monkeypatch)
    # Keep a genuine independent finding on the raw result. It must not turn
    # the unobserved DSH verdict into a complete contract at any score.
    finding = Finding("INDEPENDENT", Severity.LOW, "other", "Observed finding", "Synthetic evidence")
    result = replace(result, findings=(finding,), severity_counts=build_severity_counts((finding,)))
    repository = replace(result, categories=(), plugin_results=(result,), scope="repository")

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Incomplete DSH evidence reached recommendation, projection or snapshot binding")

    monkeypatch.setattr(consumer_mode, "native_runner_authority", forbidden)
    monkeypatch.setattr(consumer_mode, "_scan_args", forbidden)
    for scan in (result, repository):
        monkeypatch.setattr(consumer_mode, "scan_plugin", lambda *_args, _scan=scan, **_kwargs: _scan)
        with pytest.raises(RequiredScanEvidenceUnavailableError, match=DSH_VALIDATION_UNAVAILABLE):
            consumer_mode.build_consumer_mode_contract(tmp_path)
        monkeypatch.setattr(
            release_scan,
            "measured_scan",
            lambda *_args, _scan=scan, **_kwargs: (_scan, SimpleNamespace(binding=forbidden), str(tmp_path)),
        )
        with pytest.raises(RequiredScanEvidenceUnavailableError, match=DSH_VALIDATION_UNAVAILABLE):
            release_scan.scan_release(tmp_path, "a" * 40, tmp_path / "commit", "off")
    assert result.findings == (finding,)


@pytest.mark.parametrize("command", ["preflight", "scan", "release"])
def test_guard_cli_dispatch_incomplete_dsh_exits_two_without_a_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    result = _incomplete_scan(tmp_path, monkeypatch)

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Incomplete DSH evidence reached native projection or publication")

    monkeypatch.setattr(consumer_mode, "scan_plugin", lambda *_args, **_kwargs: result)
    monkeypatch.setattr(consumer_mode, "native_runner_authority", forbidden)
    monkeypatch.setattr(consumer_mode, "_scan_args", forbidden)
    monkeypatch.setattr(
        release_scan,
        "measured_scan",
        lambda *_args, **_kwargs: (result, SimpleNamespace(binding=forbidden), str(tmp_path)),
    )
    args = argparse.Namespace(
        target=str(tmp_path),
        harness=None,
        cisco_mode="off",
        enforce=True,
        json=True,
        consumer_mode=True,
        deep=False,
        source_revision="a" * 40 if command == "release" else None,
        commit_object=str(tmp_path / "commit") if command == "release" else None,
    )
    handler = (
        commands_preflight._run_guard_safe_preflight_command
        if command == "preflight"
        else commands_dispatch_local._run_guard_scan_command
    )
    output, errors = io.StringIO(), io.StringIO()
    assert commands_router._invoke_guard_handler(handler, args, output_stream=output, error_output_stream=errors) == 2
    assert not output.getvalue()
    assert errors.getvalue() == f"Error: {DSH_VALIDATION_UNAVAILABLE}\n"


def test_guard_consumer_keeps_completed_legacy_dsh_negative_and_independent_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An older runtime does not offer the new validator. The original
    # compatibility checks finish, including a genuine missing patch.
    monkeypatch.setattr(native, "runtime_answer", lambda *_args, **_kwargs: None)
    package = NormalizedPackage(
        ecosystem=Ecosystem.DEEPSEEK_HARNESS,
        package_kind="cordis-plugin",
        root_path=tmp_path,
        raw_manifest={"name": "fixture", "version": "1.2.3", "dsh": {"bundle": {"patch": "missing.yml"}}},
    )
    checks = run_deepseek_harness_checks(package)
    assert all(check.completed for check in checks)
    dsh_findings = tuple(finding for check in checks for finding in check.findings)
    assert "DSH_BUNDLE_PATH_UNSAFE" in {finding.rule_id for finding in dsh_findings}
    independent = Finding("INDEPENDENT", Severity.LOW, "other", "Observed finding", "Synthetic evidence")
    findings = (*dsh_findings, independent)
    optional = CheckResult("Optional analyzer", False, 0, 5, "not run", completed=False)
    result = ScanResult(
        score=99,
        grade="A",
        categories=(CategoryResult("DeepSeek Harness Plugin", checks), CategoryResult("Other", (optional,))),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir=str(tmp_path),
        findings=findings,
        severity_counts=build_severity_counts(findings),
    )
    observed: list[object] = []

    def authority(kind: str, args: dict[str, object]) -> dict[str, object]:
        assert kind == "consumer_mode_contract"
        observed.append(args["scan"])
        contract: dict[str, object] = {key: {} for key in consumer_mode._CONTRACT_KEYS}
        contract["install_verdict"] = {"action": "review", "can_install": False}
        return {"contract": contract}

    monkeypatch.setattr(consumer_mode, "scan_plugin", lambda *_args, **_kwargs: result)
    monkeypatch.setattr(consumer_mode, "native_runner_authority", authority)
    assert consumer_mode.build_consumer_mode_contract(tmp_path)["install_verdict"] == {
        "action": "review",
        "can_install": False,
    }
    assert len(observed) == 1
    projected = observed[0]
    assert isinstance(projected, dict)
    assert projected["findings"] == [
        {"title": finding.title, "severity": finding.severity.value} for finding in findings
    ]

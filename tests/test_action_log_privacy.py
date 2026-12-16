"""Action logs and summaries keep output locations and network errors private."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.action_runner import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_action_runner_writes_step_summary_and_registry_payload(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "github-output.txt"
    report_path = tmp_path / "scan-report.json"
    summary_path = tmp_path / "step-summary.md"
    registry_payload_path = tmp_path / "registry-payload.json"

    monkeypatch.setenv("PLUGIN_DIR", str(FIXTURES / "good-plugin"))
    monkeypatch.setenv("FORMAT", "json")
    monkeypatch.setenv("OUTPUT", str(report_path))
    monkeypatch.setenv("MIN_SCORE", "0")
    monkeypatch.setenv("FAIL_ON", "none")
    monkeypatch.setenv("CISCO_SCAN", "off")
    monkeypatch.setenv("CISCO_POLICY", "balanced")
    monkeypatch.setenv("SUBMISSION_ENABLED", "false")
    monkeypatch.setenv("SUBMISSION_SCORE_THRESHOLD", "80")
    monkeypatch.setenv("SUBMISSION_REPOS", "hashgraph-online/awesome-codex-plugins")
    monkeypatch.setenv("SUBMISSION_TOKEN", "")
    monkeypatch.setenv("SUBMISSION_LABELS", "plugin-submission")
    monkeypatch.setenv("SUBMISSION_CATEGORY", "Community Plugins")
    monkeypatch.setenv("SUBMISSION_PLUGIN_NAME", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_URL", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_DESCRIPTION", "")
    monkeypatch.setenv("SUBMISSION_AUTHOR", "")
    monkeypatch.setenv("WRITE_STEP_SUMMARY", "true")
    monkeypatch.setenv("REGISTRY_PAYLOAD_OUTPUT", str(registry_payload_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "hashgraph-online/example-good-plugin")
    monkeypatch.delenv("GITHUB_SERVER_URL", raising=False)
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_RUN_ID", "77")

    exit_code = main()

    assert exit_code == 0
    output_lines = output_path.read_text(encoding="utf-8").splitlines()
    assert f"report_path={report_path}" in output_lines
    assert f"registry_payload_path={registry_payload_path}" in output_lines

    payload_text = registry_payload_path.read_text(encoding="utf-8")
    assert '"pluginName": "Example Good Plugin"' in payload_text
    assert '"sourceRepository": "hashgraph-online/example-good-plugin"' in payload_text

    summary_text = summary_path.read_text(encoding="utf-8")
    assert "## HOL AI Plugin Scanner" in summary_text
    assert "- Score: 100/100" in summary_text
    assert "- Grade: A - Excellent" in summary_text
    assert "`report_path`" in summary_text
    assert "`registry_payload_path`" in summary_text
    assert str(tmp_path) not in summary_text


def test_action_runner_verify_mode_writes_human_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output_path = tmp_path / "verify-report.txt"
    github_output = tmp_path / "github-output.txt"

    monkeypatch.setenv("MODE", "verify")
    monkeypatch.setenv("PLUGIN_DIR", str(FIXTURES / "good-plugin"))
    monkeypatch.setenv("FORMAT", "text")
    monkeypatch.setenv("OUTPUT", str(output_path))
    monkeypatch.setenv("PROFILE", "default")
    monkeypatch.setenv("CONFIG", "")
    monkeypatch.setenv("BASELINE", "")
    monkeypatch.setenv("ONLINE", "false")
    monkeypatch.setenv("MIN_SCORE", "0")
    monkeypatch.setenv("FAIL_ON", "none")
    monkeypatch.setenv("CISCO_SCAN", "off")
    monkeypatch.setenv("CISCO_POLICY", "balanced")
    monkeypatch.setenv("SUBMISSION_ENABLED", "false")
    monkeypatch.setenv("SUBMISSION_SCORE_THRESHOLD", "80")
    monkeypatch.setenv("SUBMISSION_REPOS", "hashgraph-online/awesome-codex-plugins")
    monkeypatch.setenv("SUBMISSION_TOKEN", "")
    monkeypatch.setenv("SUBMISSION_LABELS", "plugin-submission")
    monkeypatch.setenv("SUBMISSION_CATEGORY", "Community Plugins")
    monkeypatch.setenv("SUBMISSION_PLUGIN_NAME", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_URL", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_DESCRIPTION", "")
    monkeypatch.setenv("SUBMISSION_AUTHOR", "")
    monkeypatch.setenv("WRITE_STEP_SUMMARY", "false")
    monkeypatch.setenv("REGISTRY_PAYLOAD_OUTPUT", "")
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))

    exit_code = main()

    assert exit_code == 0
    assert "Verification: PASS" in output_path.read_text(encoding="utf-8")
    assert "mode=verify" in github_output.read_text(encoding="utf-8")
    assert "verify_pass=true" in github_output.read_text(encoding="utf-8")
    logs = capsys.readouterr().out
    assert "Report written to" in logs
    assert str(tmp_path) not in logs


def test_action_runner_pr_comment_failure_is_nonfatal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output_path = tmp_path / "github-output.txt"
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps({"pull_request": {"number": 12}}), encoding="utf-8")

    monkeypatch.setenv("PLUGIN_DIR", str(FIXTURES / "good-plugin"))
    monkeypatch.setenv("FORMAT", "json")
    monkeypatch.setenv("OUTPUT", "")
    monkeypatch.setenv("MIN_SCORE", "0")
    monkeypatch.setenv("FAIL_ON", "none")
    monkeypatch.setenv("CISCO_SCAN", "off")
    monkeypatch.setenv("CISCO_POLICY", "balanced")
    monkeypatch.setenv("SUBMISSION_ENABLED", "false")
    monkeypatch.setenv("SUBMISSION_SCORE_THRESHOLD", "80")
    monkeypatch.setenv("SUBMISSION_REPOS", "hashgraph-online/awesome-codex-plugins")
    monkeypatch.setenv("SUBMISSION_TOKEN", "")
    monkeypatch.setenv("SUBMISSION_LABELS", "plugin-submission")
    monkeypatch.setenv("SUBMISSION_CATEGORY", "Community Plugins")
    monkeypatch.setenv("SUBMISSION_PLUGIN_NAME", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_URL", "")
    monkeypatch.setenv("SUBMISSION_PLUGIN_DESCRIPTION", "")
    monkeypatch.setenv("SUBMISSION_AUTHOR", "")
    monkeypatch.setenv("WRITE_STEP_SUMMARY", "false")
    monkeypatch.setenv("REGISTRY_PAYLOAD_OUTPUT", "")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "hashgraph-online/example-good-plugin")
    monkeypatch.delenv("GITHUB_API_URL", raising=False)
    monkeypatch.setattr(
        "codex_plugin_scanner.action_runner.upsert_pr_comment",
        lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("boom")),
    )

    exit_code = main()
    output_lines = output_path.read_text(encoding="utf-8").splitlines()
    stderr = capsys.readouterr().err

    assert exit_code == 0
    assert "pr_comment_status=failed" in output_lines
    assert "Warning: failed to update PR comment" in stderr
    assert "boom" not in stderr

"""Verification reports and detailed comments share only public facts."""

import json
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import action_runner
from codex_plugin_scanner.github_reporting import GitHubPrCommentResult
from codex_plugin_scanner.models import ScanSkipTarget
from codex_plugin_scanner.quality_artifact_verification import QualityArtifactProjectionError
from codex_plugin_scanner.verification import build_verification_payload
from codex_plugin_scanner.verification_case import RuntimeTrace, VerificationCase, VerificationResult


@pytest.mark.parametrize(("fmt", "save"), [("json", False), ("json", True), ("text", False), ("text", True)])
def test_verify_public_outputs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str, save: bool
) -> None:
    private = "private-fixture"
    result = VerificationResult(
        False,
        (VerificationCase("mcp", f"stdio launch:{private}", False, f"Sensitive header {private}", "timeout"),),
        f"/work/{private}",
        (RuntimeTrace("mcp", private, ("run", private), 1, private, private, transport="stdio"),),
        scope="repository",
        marketplace_file=private,
        plugin_results=(VerificationResult(False, (), private, plugin_name=private),),
        skipped_targets=(ScanSkipTarget(private, private, private),),
    )
    event = tmp_path / "event.json"
    _ = event.write_text('{"pull_request":{"number":12}}', encoding="utf-8")
    report = tmp_path / "report"
    output = tmp_path / "outputs"
    for key, value in {
        "MODE": "verify",
        "PLUGIN_DIR": str(tmp_path),
        "FORMAT": fmt,
        "ONLINE": "false",
        "OUTPUT": str(report) if save else "",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_TOKEN": "test-token",
        "GITHUB_REPOSITORY": "example/plugin",
        "PR_COMMENT": "auto",
        "PR_COMMENT_STYLE": "detailed",
        "WRITE_STEP_SUMMARY": "false",
    }.items():
        monkeypatch.setenv(key, value)
    comments: list[str] = []

    def capture(**kwargs: object) -> GitHubPrCommentResult:
        comments.append(str(kwargs["body"]))
        return GitHubPrCommentResult(status="created", comment_id="101", comment_url="")

    def verify(_path: Path, *, online: bool) -> VerificationResult:
        assert not online
        return result

    monkeypatch.setattr(action_runner, "verify_plugin", verify)
    monkeypatch.setattr(action_runner, "upsert_pr_comment", capture)
    assert action_runner.main() == 1
    logs = capsys.readouterr()
    rendered = report.read_text(encoding="utf-8") if save else logs.out
    assert private not in rendered + logs.out + logs.err + "".join(comments)
    assert len(comments) == 1 and "stdio launch" in comments[0]
    assert "verify_pass=false" in output.read_text(encoding="utf-8")
    assert "stdio launch" in rendered
    if fmt == "json":
        payload = cast(dict[str, object], json.loads(rendered))
        assert payload["repository"] == {"localPluginCount": 1, "skippedTargetCount": 1}
        assert payload["traces"] == [{"component": "mcp", "transport": "stdio", "returncode": 1, "timed_out": False}]
    assert private in json.dumps(build_verification_payload(result))


def test_projection_failure_preserves_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(_result: VerificationResult) -> None:
        raise QualityArtifactProjectionError()

    report = tmp_path / "report.json"
    outputs = tmp_path / "outputs"
    summary = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("WRITE_STEP_SUMMARY", "true")
    _ = report.write_text("previous", encoding="utf-8")
    monkeypatch.setenv("MODE", "verify")
    monkeypatch.setenv("FORMAT", "json")
    monkeypatch.setenv("PLUGIN_DIR", str(Path(__file__).parent / "fixtures" / "good-plugin"))
    monkeypatch.setenv("OUTPUT", str(report))
    monkeypatch.setenv("ONLINE", "false")
    monkeypatch.setattr("codex_plugin_scanner.action_verify_report.shareable_verification", refuse)
    assert action_runner.main() == 2
    assert report.read_text(encoding="utf-8") == "previous"
    assert "Verification report unavailable" in capsys.readouterr().err
    assert "action_exit_code=2" in outputs.read_text(encoding="utf-8")
    assert "report_path=" in outputs.read_text(encoding="utf-8").splitlines()
    assert str(report) not in summary.read_text(encoding="utf-8")

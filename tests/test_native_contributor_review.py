"""Private numeric rank transport and public contributor report parity."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import action_runner
from codex_plugin_scanner import contributor_review as review
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import Finding, ScanResult, Severity

_FEATURE = "native-scanner-contributor-review-v1"


def _require_native() -> None:
    if not runtime_offers(_FEATURE):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching contributor review runtime required")
        pytest.skip("matching contributor review runtime unavailable")


def _absent(*_args: object, **_kwargs: object) -> None:
    return None


def _fixture(root: Path) -> list[str]:
    manifest = root / ".codex-plugin"
    manifest.mkdir()
    _ = (manifest / "plugin.json").write_text('{"name":"example"}', encoding="utf-8")
    return ["scan", str(root), "--cisco-mcp-scan", "off", "--cisco-skill-scan", "off"]


def test_public_json_and_markdown_keep_evidence_and_fixed_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_native()
    args = _fixture(tmp_path)
    with monkeypatch.context() as old:
        old.setattr(review, "runtime_answer", _absent)
        assert main([*args, "--format", "json"]) == 0
        before = json.dumps(json.loads(capsys.readouterr().out)["contributorReview"])
        assert main([*args, "--format", "markdown"]) == 0
        before_markdown = capsys.readouterr().out

    def no_legacy(_findings: object) -> None:
        pytest.fail("matching runtime must own contributor projection")

    monkeypatch.setattr(review, "_legacy_groups", no_legacy)
    assert main([*args, "--format", "json"]) == 0
    after = cast(dict[str, object], json.loads(capsys.readouterr().out)["contributorReview"])
    assert cast(int, after["findingCount"]) > 0 and not after["automaticApproval"]
    assert json.dumps(after) == before
    assert main([*args, "--format", "markdown"]) == 0
    output = capsys.readouterr().out
    assert "Contributor review pathway" in output
    assert output == before_markdown


def test_multiframe_rank_order_and_cross_frame_dedup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native()
    finding = Finding(
        "PRIVATE_RULE",
        Severity.LOW,
        "Private category",
        "Private title",
        "Private description",
        "Private remediation",
        "private-folder/example.py",
    )
    base = (
        finding,
        replace(finding, file_path=None),
        replace(finding, file_path=""),
        replace(finding, remediation=None),
        replace(finding, remediation=""),
        replace(finding, line_number=None),
        replace(finding, line_number=0),
    )
    # One natural full frame boundary plus a second frame, with many identical
    # rows and distinct evidence hidden behind nullable-field rank flags.
    findings = base * 640
    scan = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=findings)
    with monkeypatch.context() as old:
        old.setattr(review, "runtime_answer", _absent)
        expected = review.build_contributor_review(scan)

    original: Callable[..., dict[str, object] | None] = review.runtime_answer
    deadlines: list[float] = []

    def inspect(
        feature: str, command: str, request: Callable[[], dict[str, object]], *, deadline: float, **kwargs: object
    ) -> dict[str, object] | None:
        deadlines.append(deadline)

        def checked() -> dict[str, object]:
            payload = request()
            assert set(payload) == {"schema", "rows"}
            rows = cast(list[tuple[int, ...]], payload["rows"])
            assert all(len(row) == 12 and all(type(rank) is int for rank in row) for row in rows)
            encoded = json.dumps(payload)
            assert "Private" not in encoded and "private-folder" not in encoded
            return payload

        return original(feature, command, checked, deadline=deadline, **kwargs)

    monkeypatch.setattr(review, "runtime_answer", inspect)
    assert review.build_contributor_review(scan) == expected
    assert len(deadlines) == 2 and deadlines[0] == deadlines[1]


@pytest.mark.parametrize("failure", ["refusal", "false-approval", "different-evidence", "deep"])
def test_selected_cli_failure_cannot_overwrite_existing_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failure: str
) -> None:
    args = _fixture(tmp_path)
    previous = tmp_path / "report.json"
    _ = previous.write_text("existing report", encoding="utf-8")

    def refused(
        _feature: str, _command: str, request: Callable[[], dict[str, object]], **_kw: object
    ) -> dict[str, object] | None:
        payload = request()
        rows = cast(list[tuple[int, ...]], payload["rows"])
        if failure == "refusal":
            return None
        if failure == "deep":
            raise RecursionError
        groups = [[0, 0], *[[index] for index in range(1, len(rows))]]
        reply: dict[str, object] = {"schema": payload["schema"], "groups": groups}
        if failure == "false-approval":
            reply["automaticApproval"] = True
        return reply

    def no_legacy(_findings: object) -> None:
        pytest.fail("a selected contributor review failure must not fall back")

    monkeypatch.setattr(review, "runtime_answer", refused)
    monkeypatch.setattr(review, "_legacy_groups", no_legacy)
    assert main([*args, "--format", "json", "--output", str(previous)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "native_scanner_contributor_review_unavailable" in captured.err
    assert previous.read_text(encoding="utf-8") == "existing report"


def test_refused_second_frame_never_returns_first_frame_members(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = Finding("EXAMPLE", Severity.LOW, "example", "Example", "Example finding")
    result = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=(sample, sample))
    monkeypatch.setattr(review, "_MAX_FRAME_ROWS", 1)
    deadlines: list[float] = []

    def answer(
        _feature: str, _command: str, request: Callable[[], dict[str, object]], *, deadline: float, **_kwargs: object
    ) -> dict[str, object] | None:
        deadlines.append(deadline)
        payload = request()
        if len(deadlines) > 1:
            return None
        return {"schema": payload["schema"], "groups": [[0]]}

    monkeypatch.setattr(review, "runtime_answer", answer)
    with pytest.raises(review.NativeContributorReviewUnavailableError):
        _ = review.build_contributor_review(result)
    assert len(deadlines) == 2 and deadlines[0] == deadlines[1]


def _action_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, output_format: str
) -> tuple[Path, Path, Path]:
    plugin = tmp_path / "example"
    plugin.mkdir()
    _ = _fixture(plugin)
    report = tmp_path / "report.json"
    sidecar = tmp_path / "universal.json"
    outputs = tmp_path / "outputs.txt"
    for key, value in {
        "PLUGIN_DIR": str(plugin),
        "MODE": mode,
        "FORMAT": output_format,
        "OUTPUT": str(report),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "GITHUB_OUTPUT": str(outputs),
        "ONLINE": "false",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "MIN_SCORE": "0",
        "FAIL_ON": "none",
        "REPORT_TO_HOL": "false",
        "UPLOAD_SARIF": "false",
        "SUBMISSION_ENABLED": "false",
        "PR_COMMENT": "off",
        "PUBLISH_HINT": "false",
        "WRITE_STEP_SUMMARY": "false",
        "GITHUB_EVENT_PATH": "",
    }.items():
        monkeypatch.setenv(key, value)
    return report, sidecar, outputs


@pytest.mark.parametrize(("mode", "output_format"), [("scan", "json"), ("scan", "markdown"), ("submit", "json")])
def test_action_selected_triage_refusal_keeps_both_reports_and_structured_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mode: str, output_format: str
) -> None:
    report, sidecar, outputs = _action_outputs(tmp_path, monkeypatch, mode, output_format)
    _ = report.write_bytes(b"previous primary report")
    _ = sidecar.write_bytes(b"previous sidecar")
    requests: list[dict[str, object]] = []

    def refuse(_feature: str, _command: str, request: Callable[[], dict[str, object]], **_kwargs: object) -> None:
        requests.append(request())

    def no_legacy(_findings: object) -> None:
        pytest.fail("selected Action triage must not silently fall back")

    monkeypatch.setattr(review, "runtime_answer", refuse)
    monkeypatch.setattr(review, "_legacy_groups", no_legacy)
    assert action_runner.main() == 2
    assert len(requests) == 1
    assert "native_scanner_contributor_review_unavailable" in capsys.readouterr().err
    assert report.read_bytes() == b"previous primary report"
    assert sidecar.read_bytes() == b"previous sidecar"
    action_outputs = outputs.read_text(encoding="utf-8").splitlines()
    assert {"action_exit_code=2", "report_path=", "universal_path="} <= set(action_outputs)


def test_native_action_triage_preserves_json_and_sidecar_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    report, sidecar, _ = _action_outputs(tmp_path, monkeypatch, "scan", "json")
    with monkeypatch.context() as old:
        old.setattr(review, "runtime_answer", _absent)
        assert action_runner.main() == 0
        baseline = cast(dict[str, object], json.loads(report.read_text(encoding="utf-8")))

    def no_legacy(_findings: object) -> None:
        pytest.fail("matching Action triage must not fall back")

    monkeypatch.setattr(review, "_legacy_groups", no_legacy)
    assert action_runner.main() == 0
    primary = cast(dict[str, object], json.loads(report.read_text(encoding="utf-8")))
    secondary = cast(dict[str, object], json.loads(sidecar.read_text(encoding="utf-8")))
    assert json.dumps(primary["contributorReview"]) == json.dumps(baseline["contributorReview"])
    assert primary == secondary

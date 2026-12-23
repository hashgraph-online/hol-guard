"""Private numeric rank transport and public contributor report parity."""

from __future__ import annotations

import base64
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
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer, runtime_offers
from codex_plugin_scanner.models import Finding, ScanResult, Severity

_FEATURE = "native-scanner-contributor-review-v2"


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


def test_global_rank_order_and_dedup(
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
    # Exceed the previous frame size; duplicates straddle the old boundary.
    findings = base * 640
    scan = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=findings)
    with monkeypatch.context() as old:
        old.setattr(review, "runtime_answer", _absent)
        expected = review.build_contributor_review(scan)

    original: Callable[..., dict[str, object] | None] = runtime_answer
    deadlines: list[float] = []

    def inspect(
        feature: str,
        command: str,
        request: Callable[[], dict[str, object]],
        *,
        deadline: float,
        **kwargs: object,
    ) -> dict[str, object] | None:
        deadlines.append(deadline)

        def checked() -> dict[str, object]:
            payload = request()
            assert set(payload) == {"schema", "row_count", "ranks"}
            assert payload["row_count"] == len(findings)
            packed = base64.b64decode(cast(str, payload["ranks"]), validate=True)
            assert len(packed) == len(findings) * 36
            assert all(
                int.from_bytes(packed[index : index + 3], "big") < len(findings) for index in range(0, len(packed), 3)
            )
            encoded = json.dumps(payload)
            assert "Private" not in encoded and "private-folder" not in encoded
            return payload

        return original(feature, command, checked, deadline=deadline, **kwargs)

    monkeypatch.setattr(review, "runtime_answer", inspect)
    assert review.build_contributor_review(scan) == expected
    assert len(deadlines) == 1


@pytest.mark.parametrize("failure", ["refusal", "false-approval", "different-evidence", "deep"])
def test_selected_cli_failure_cannot_overwrite_existing_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    args = _fixture(tmp_path)
    previous = tmp_path / "report.json"
    _ = previous.write_text("existing report", encoding="utf-8")

    def refused(
        _feature: str,
        _command: str,
        request: Callable[[], dict[str, object]],
        **_kw: object,
    ) -> dict[str, object] | None:
        payload = request()
        count = cast(int, payload["row_count"])
        if failure == "refusal":
            return None
        if failure == "deep":
            raise RecursionError
        packed = base64.b64decode(cast(str, payload["ranks"]))
        memberships: dict[bytes, list[int]] = {}
        for index in range(count):
            memberships.setdefault(packed[index * 36 : (index + 1) * 36], []).append(index)
        groups = [memberships[key] for key in sorted(memberships)]
        if failure == "different-evidence":
            assert len(groups) >= 2
            groups = [sorted(groups[0] + groups[1]), *groups[2:]]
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


@pytest.mark.parametrize("groups", [[[0]], [[0], [1]], [[1, 0]], [[0, True]], [[0, 2]]])
def test_selected_reply_must_conserve_exact_ordinals(monkeypatch: pytest.MonkeyPatch, groups: object) -> None:
    sample = Finding("EXAMPLE", Severity.LOW, "example", "Example", "Example finding")
    result = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=(sample, sample))

    def answer(
        _feature: str,
        _command: str,
        request: Callable[[], dict[str, object]],
        **_kwargs: object,
    ) -> dict[str, object]:
        payload = request()
        return {"schema": payload["schema"], "groups": groups}

    monkeypatch.setattr(review, "runtime_answer", answer)
    with pytest.raises(review.NativeContributorReviewUnavailableError):
        _ = review.build_contributor_review(result)


@pytest.mark.parametrize("windows_limit", [False, True])
def test_platform_single_wire_fits_launcher_and_pure_larger_input(
    monkeypatch: pytest.MonkeyPatch, windows_limit: bool
) -> None:
    if windows_limit:
        monkeypatch.setattr(review, "_MAX_ROWS", 32_768)
    sample = Finding("EXAMPLE", Severity.LOW, "example", "Example", "Example finding")
    count = review._MAX_ROWS
    scan = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=(sample,) * count)

    def full(
        _feature: str,
        _command: str,
        request: Callable[[], dict[str, object]],
        **_kwargs: object,
    ) -> dict[str, object]:
        payload = request()
        assert payload["row_count"] == count
        wire = json.dumps({"op": "launch", "input_text": json.dumps(payload, sort_keys=True)})
        assert 48 * count < len(wire) < 48 * count + 1024
        return {"schema": payload["schema"], "groups": [list(range(count))]}

    monkeypatch.setattr(review, "runtime_answer", full)
    groups = cast(list[dict[str, object]], review.build_contributor_review(scan)["groups"])
    assert len(groups) == 1 and groups[0]["occurrences"] == count
    monkeypatch.setattr(review, "runtime_answer", _absent)
    larger = replace(scan, findings=(*scan.findings, sample))
    groups = cast(list[dict[str, object]], review.build_contributor_review(larger)["groups"])
    assert len(groups) == 1 and groups[0]["occurrences"] == count + 1


@pytest.mark.parametrize("repeat", [False, True])
def test_large_native_tier_preserves_membership_order_and_privacy(
    monkeypatch: pytest.MonkeyPatch, repeat: bool
) -> None:
    _require_native()
    monkeypatch.setattr(review, "_MAX_ROWS", 7)
    source = Finding(
        "PRIVATE_EXAMPLE",
        Severity.LOW,
        "Private category",
        "Private title",
        "Private description",
    )
    shuffled = [15, 2, 7, 3, 4, 1, 6, 5, 8, 14, 10, 11, 12, 13, 9, 0]
    ordinary = tuple(replace(source, file_path=f"private/{index:02d}", line_number=index % 2) for index in shuffled)
    # Exercise split prefixes, frame-edge equality, and a hot identical leaf
    # with duplicate keys interspersed across the source ordinals.
    findings = ordinary + (source,) * 15 + ordinary if repeat else ordinary + ordinary
    scan = ScanResult(100, "A", (), "2026-01-01T00:00:00Z", "example", findings=findings)
    with monkeypatch.context() as old:
        old.setattr(review, "runtime_answer", _absent)
        expected = review.build_contributor_review(scan)
    received: list[str] = []
    original: Callable[..., dict[str, object] | None] = runtime_answer

    def inspect(
        feature: str,
        command: str,
        request: Callable[[], dict[str, object] | None],
        **kwargs: object,
    ) -> dict[str, object] | None:
        def checked() -> dict[str, object] | None:
            payload = request()
            if payload is not None:
                wire = json.dumps(payload)
                assert "Private" not in wire and "private/" not in wire
                assert 0 < cast(int, payload["row_count"]) <= 7
                received.append("uniform" if "uniform" in payload else "ordinary")
            return payload

        return original(feature, command, checked, **kwargs)

    def no_legacy(_findings: object) -> None:
        pytest.fail("large selected runtime must not fall back")

    monkeypatch.setattr(review, "runtime_answer", inspect)
    monkeypatch.setattr(review, "_legacy_groups", no_legacy)
    assert review.build_contributor_review(scan) == expected
    assert received.count("ordinary") > 1
    assert received.count("uniform") == (3 if repeat else 0)


@pytest.mark.parametrize("entry", ["cli", "action-scan"])
@pytest.mark.parametrize("failure", ["refusal", "cancellation"])
def test_large_selected_later_failure_is_atomic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    entry: str,
    failure: str,
) -> None:
    def run() -> int:
        if entry == "cli":
            return main([*args, "--format", "json", "--output", str(previous)])
        return action_runner.main()

    sidecar = None
    if entry == "cli":
        args = _fixture(tmp_path)
        previous = tmp_path / "report.json"
    else:
        previous, sidecar, _ = _action_outputs(tmp_path, monkeypatch, entry.split("-")[1], "json")
        _ = sidecar.write_text("existing sidecar", encoding="utf-8")
        args = []
    _ = previous.write_text("existing report", encoding="utf-8")
    monkeypatch.setattr(review, "_MAX_ROWS", 1)
    calls = 0

    def answer(
        _feature: str,
        _command: str,
        request: Callable[[], dict[str, object] | None],
        **_kwargs: object,
    ) -> dict[str, object] | None:
        nonlocal calls
        payload = request()
        if payload is None:
            return None
        calls += 1
        if calls == 2:
            return None
        return {"schema": payload["schema"], "groups": [[0]]}

    if failure == "cancellation":
        stop_checks = 0

        def stop_after_first_validated_frame() -> bool:
            nonlocal stop_checks
            if calls != 1:
                return False
            stop_checks += 1
            # A one-row frame checks before visiting the ordinal and on exit.
            return stop_checks > 2

        monkeypatch.setattr(review, "native_process_stop_requested", stop_after_first_validated_frame)
    monkeypatch.setattr(review, "runtime_answer", answer)
    assert run() == 2
    assert calls == (1 if failure == "cancellation" else 2)
    assert previous.read_text(encoding="utf-8") == "existing report"
    if sidecar is not None:
        assert sidecar.read_text(encoding="utf-8") == "existing sidecar"
    captured = capsys.readouterr()
    assert not captured.out
    assert "native_scanner_contributor_review_unavailable" in captured.err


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


@pytest.mark.parametrize(
    ("mode", "output_format"),
    [("scan", "json"), ("scan", "markdown")],
)
def test_action_selected_triage_refusal_keeps_both_reports_and_structured_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    output_format: str,
) -> None:
    report, sidecar, outputs = _action_outputs(tmp_path, monkeypatch, mode, output_format)
    _ = report.write_bytes(b"previous primary report")
    _ = sidecar.write_bytes(b"previous sidecar")
    requests: list[dict[str, object]] = []

    def refuse(
        _feature: str,
        _command: str,
        request: Callable[[], dict[str, object]],
        **_kwargs: object,
    ) -> None:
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


def test_action_submit_uses_only_quality_sections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import reporting

    report, sidecar, _ = _action_outputs(tmp_path, monkeypatch, "submit", "json")
    _ = sidecar.write_bytes(b"existing sidecar")

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("submission artifact does not consume contributor groups")

    monkeypatch.setattr(reporting, "build_contributor_review", unexpected)
    monkeypatch.setattr(review, "runtime_answer", unexpected)
    assert action_runner.main() != 2
    artifact = json.loads(report.read_text(encoding="utf-8"))
    assert artifact["schema_version"] == "plugin-quality.v1"
    assert {"trust", "universal"} <= artifact["scan"].keys()
    assert "contributorReview" not in artifact["scan"]
    assert sidecar.read_bytes() == b"existing sidecar"

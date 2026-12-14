"""Portable action reports must match across output formats and host spellings."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from codex_plugin_scanner.models import Finding, ScanResult, Severity
from codex_plugin_scanner.reporting import build_json_payload

from codex_plugin_scanner import action_report_native as native
from codex_plugin_scanner import action_scan_reports as reports
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers


def test_installed_action_report_uses_native_locations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    offered = runtime_offers("native-scanner-action-report-locations-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Native report location projection is required"
    elif not offered:
        pytest.skip("No matching native report location capability installed")
    root = tmp_path.resolve() / "checkout" / "packages" / "catalog"
    paths = (
        str(root / "docs" / "a file.md"),
        str(tmp_path / "outside.md"),
        "docs/guide.txt",
        "../outside.md",
        "résumé.py",
    )
    findings = tuple(
        Finding(f"RULE_{index}", Severity.HIGH, "security", "Synthetic fixture", "Fixture", file_path=path)
        for index, path in enumerate(paths)
    )
    result = ScanResult(90, "A", (), "2026-12-14T00:00:00Z", str(root), findings=findings)
    prior = build_json_payload(result, profile="default", policy_pass=True, raw_score=90)
    prior["pluginDir"] = r"D:\fixture\checkout"
    prior["universal"] = {
        "findings": [{"ruleId": "OLD", "severity": "low", "filePath": r"D:\fixture\checkout\old\tool"}],
    }

    def outputs() -> tuple[str, ...]:
        return tuple(
            reports.render_action_scan_output(
                result,
                output_format=mode,
                profile="default",
                policy_pass=True,
                raw_score=90,
                release_baseline=prior,
                workspace=str(tmp_path / "checkout"),
            )
            for mode in ("json", "text", "markdown", "sarif")
        )

    with monkeypatch.context() as legacy:
        legacy.setattr(native, "runtime_answer", lambda *args, **kwargs: None)
        expected = outputs()

    def fail(_path: str | None, _root: Path) -> None:
        pytest.fail("Matching runtime did not own the report path projection")

    monkeypatch.setattr(reports, "_report_location", fail)
    assert outputs() == expected


def test_selected_report_projection_does_not_publish_after_bad_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **options: object) -> None:
        dispatch = options["on_dispatch"]
        assert callable(dispatch)
        dispatch()

    monkeypatch.setattr(native, "runtime_answer", refuse)
    with pytest.raises(native.NativeActionReportError, match="unavailable"):
        native.native_locations(["docs/example.md"], tmp_path)


def test_surrogate_path_declines_before_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_feature: str, _command: str, build: object, **_options: object) -> None:
        assert callable(build)
        assert build() is None

    monkeypatch.setattr(native, "runtime_answer", refuse)
    assert native.native_locations(["filename-\udcff"], tmp_path, include_uri=True) is None


def test_action_does_not_replace_outputs_after_location_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner import action_runner

    plugin = tmp_path / "fixture-catalog"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture-catalog","version":"1.0.0","description":"Fixture"}', encoding="utf-8"
    )
    report = tmp_path / "report.json"
    sidecar = tmp_path / "sidecar.json"
    report.write_text("previous report", encoding="utf-8")
    sidecar.write_text("previous sidecar", encoding="utf-8")
    for key, value in {
        "MODE": "scan",
        "PLUGIN_DIR": str(plugin),
        "FORMAT": "json",
        "OUTPUT": str(report),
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

    def refuse(*_args: object, **options: object) -> None:
        dispatch = options["on_dispatch"]
        assert callable(dispatch)
        dispatch()

    monkeypatch.setattr(native, "runtime_answer", refuse)
    assert action_runner.main() == 2
    assert "Native scanner report locations were unavailable." in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == "previous report"
    assert sidecar.read_text(encoding="utf-8") == "previous sidecar"
    assert "action_exit_code=2" in (tmp_path / "outputs.txt").read_text(encoding="utf-8")

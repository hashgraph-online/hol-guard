"""The installed native scanner must return the same manifest diagnostics."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.reporting import build_json_payload

from codex_plugin_scanner.checks import manifest, manifest_native
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.scanner import scan_plugin


def _plugin(root: Path) -> None:
    (root / ".codex-plugin").mkdir()
    (root / "logo.svg").write_text("<svg/>", encoding="utf-8")
    (root / ".codex-plugin/plugin.json").write_text(
        json.dumps(
            {
                "name": "sample-weather-catalog",
                "version": "\u0661.\u0662.\u0663",
                "description": "Public catalog",
                "skills": "./skills",
                "interface": {
                    "displayName": "Weather catalog",
                    "shortDescription": "Public",
                    "longDescription": "An example public catalog",
                    "developerName": "Example",
                    "category": "Catalog",
                    "capabilities": ["browse"],
                    "composerIcon": "./logo.svg",
                    "logo": "./logo.svg",
                    "screenshots": ["./logo.svg", None],
                    "websiteURL": "https://example.com",
                    "privacyPolicyURL": "https://example.com/privacy",
                    "termsOfServiceURL": "https://example.com/terms",
                },
                "unused_field": "this field does not affect manifest scoring",
            }
        ),
        encoding="utf-8",
    )


def _stable(report: ScanResult) -> ScanResult:
    trust = report.trust_report
    return replace(
        report,
        timestamp="2026-12-14T00:00:00Z",
        trust_report=replace(trust, computed_at="2026-12-14T00:00:00Z") if trust is not None else None,
    )


def test_matching_native_runtime_preserves_public_manifest_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    offers = runtime_offers("native-scanner-manifest-validation-v1")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offers, "Native regression jobs must expose manifest validation"
    elif not offers:
        pytest.skip("Matching native manifest validation is not installed")
    _plugin(tmp_path)
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as compatibility:
        compatibility.setattr(manifest_native, "native_manifest_checks", lambda _path: None)
        expected = _stable(scan_plugin(tmp_path, options))

    def not_legacy(_path: Path) -> None:
        pytest.fail("The matching runtime should own the manifest check rows")

    monkeypatch.setattr(manifest, "run_manifest_checks", not_legacy)
    actual = _stable(scan_plugin(tmp_path, options))
    assert actual == expected
    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    assert build_json_payload(actual, now=now) == build_json_payload(expected, now=now)


def test_selected_native_refusal_is_not_legacy_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **options: object) -> None:
        callback = options["on_dispatch"]
        assert callable(callback)
        callback()

    def not_legacy(_path: Path) -> None:
        pytest.fail("Legacy scanner checks must not run after a selected native refusal")

    monkeypatch.setattr(manifest_native, "runtime_answer", refuse)
    monkeypatch.setattr(manifest, "run_manifest_checks", not_legacy)
    with pytest.raises(manifest_native.NativeManifestValidationError):
        manifest_native.run_manifest_checks(tmp_path)


def test_manifest_declines_the_native_path_budget_before_probing_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        json.dumps({"apps": ["./public-docs", "./public-examples"]}),
        encoding="utf-8",
    )

    def no_paths(*_args: object, **_options: object) -> None:
        pytest.fail("Over-budget native manifests must not take filesystem snapshots")

    monkeypatch.setattr(manifest_native, "_PATH_FACT_LIMIT", 1)
    monkeypatch.setattr(manifest_native, "safe_manifest_path", no_paths)
    assert manifest_native._request(tmp_path) is None


def test_deep_manifest_metadata_declines_before_dispatch(tmp_path: Path) -> None:
    _plugin(tmp_path)
    path = tmp_path / ".codex-plugin/plugin.json"
    data = json.loads(path.read_text())
    value: object = "catalog"
    for _ in range(160):
        value = [value]
    data["keywords"] = value
    path.write_text(json.dumps(data))
    assert manifest_native._request(tmp_path) is None


def test_screenshot_probing_stops_after_first_invalid_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    probed: list[str] = []

    def inspect(_root: Path, path: str, *, require_exists: bool) -> bool:
        assert require_exists
        probed.append(path)
        if path == "later-screenshot.svg":
            pytest.fail("a screenshot after the first invalid one must not be probed")
        return False

    monkeypatch.setattr(manifest_native, "safe_manifest_path", inspect)
    facts = manifest_native._path_facts(
        tmp_path, {"interface": {"screenshots": ["missing.svg", "later-screenshot.svg"]}}
    )
    assert probed == ["missing.svg"]
    assert facts == [{"path": "missing.svg", "require_exists": True, "allowed": False}]


def test_dispatched_expiry_names_the_manifest_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter((10.0, 15.0))
    monkeypatch.setattr(manifest_native.time, "monotonic", lambda: next(times))

    def expired(*_args: object, **options: object) -> None:
        callback = options["on_dispatch"]
        assert callable(callback)
        callback()

    monkeypatch.setattr(manifest_native, "runtime_answer", expired)
    with pytest.raises(manifest_native.NativeManifestValidationError, match="deadline"):
        manifest_native.run_manifest_checks(tmp_path)


def test_serializer_reserved_metadata_is_not_dispatched() -> None:
    assert not manifest_native._fits_native_json({"keywords": [{"$serde_json::private::fixture": []}]})
    assert manifest_native._fits_native_json({"keywords": [{"ordinary": []}]})


@pytest.mark.parametrize("command", ["scan", "lint", "submit"])
def test_scanner_cli_reports_selected_native_refusal(
    command: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _plugin(tmp_path)
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    artifact = tmp_path / "attestation.json"

    def refuse(*_args: object, **options: object) -> None:
        callback = options["on_dispatch"]
        assert callable(callback)
        callback()

    def not_legacy(_path: Path) -> None:
        pytest.fail("Legacy scanner checks must not run after a selected native refusal")

    monkeypatch.setattr(manifest_native, "runtime_answer", refuse)
    monkeypatch.setattr(manifest, "run_manifest_checks", not_legacy)
    args = [command, str(tmp_path)]
    if command == "scan":
        args += ["--cisco-skill-scan", "off", "--cisco-mcp-scan", "off"]
    if command == "submit":
        args += ["--attest", str(artifact)]
    assert main(args) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err == (
        f"{command.capitalize()} could not finish: The selected runtime did not return manifest checks.\n"
    )
    assert not artifact.exists()

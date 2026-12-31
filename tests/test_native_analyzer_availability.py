"""Exact analyzer-gap confidence/fingerprint parity and atomic refusal."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import action_runner, scanner_analyzer_availability, universal_result
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import IntegrationResult, ScanResult

_FEATURE = "native-scanner-analyzer-availability-v1"


def _decision(scan: ScanResult) -> universal_result.ScanDecisionMetadata:
    return universal_result.build_scan_decision_metadata(
        scan,
        profile="default",
        policy_pass=True,
        verify_pass=True,
        raw_score=95,
        effective_score=95,
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def test_linked_exact_gap_fingerprint_and_confidence_many_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    if not runtime_offers(_FEATURE):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("native analyzer coverage capability required")
        pytest.skip("native analyzer coverage capability unavailable")
    integrations = tuple(
        IntegrationResult(
            f"Évasion:例:{index}",
            status,
            "Synthetic metadata only",
            metadata={
                "applicability": applicability,
                "input_coverage": coverage,
                "analyzer_gaps": failed,
                "analyzers": " β, \u03b1, β ",
            },
        )
        for index, (status, applicability, coverage, failed) in enumerate(
            (status, applicability, coverage, failed)
            for _ in range(60)
            for status in (
                " EnAbled ",
                "completed",
                "passed",
                "ok",
                "partial",
                "unavailable",
                "timed_out",
                "timeout",
                "failed",
                "error",
                "skipped",
                " ",
                "é未知",
            )
            for applicability in ("applies", "not_applicable")
            for coverage in ("skipped", "incomplete", "")
            for failed in (" z, æ, z ", "")
        )
    )
    assert len(integrations) > 4096
    scan = ScanResult(95, "A", (), "2026-01-01T00:00:00Z", "example", integrations=integrations)

    def unavailable(*_args: object, **_kwargs: object) -> None:
        return None

    with monkeypatch.context() as old:
        old.setattr(scanner_analyzer_availability, "runtime_answer", unavailable)
        legacy = _decision(scan)

    def wrong_legacy(_facts: object) -> None:
        pytest.fail("selected analyzer projection must not fall back")

    monkeypatch.setattr(scanner_analyzer_availability, "_legacy_rows", wrong_legacy)
    candidate = _decision(scan)
    assert (
        json.dumps(candidate.coverage, ensure_ascii=False).encode()
        == json.dumps(legacy.coverage, ensure_ascii=False).encode()
    )
    assert candidate.decision == legacy.decision


@pytest.mark.parametrize("row", [[True, False, 0, 0], [True, True, 0, 3]], ids=["false-complete", "wrong-kind"])
def test_structurally_valid_wrong_projection_is_refused(monkeypatch: pytest.MonkeyPatch, row: list[object]) -> None:
    scan = ScanResult(
        95,
        "A",
        (),
        "2026-01-01T00:00:00Z",
        "example",
        integrations=(IntegrationResult("offline", "unavailable", "Synthetic offline analyzer"),),
    )

    def optimistic(
        _feature: str, _command: str, request: Callable[[], dict[str, object]], **_kw: object
    ) -> dict[str, object]:
        return {"schema": request()["schema"], "rows": [row]}

    monkeypatch.setattr(scanner_analyzer_availability, "runtime_answer", optimistic)
    with pytest.raises(scanner_analyzer_availability.NativeAnalyzerAvailabilityError):
        _ = _decision(scan)


@pytest.mark.parametrize("entry", ["cli", "action-scan", "action-submit"])
def test_selected_analyzer_refusal_preserves_both_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], entry: str
) -> None:
    plugin = tmp_path / "sample"
    manifest = plugin / ".codex-plugin"
    manifest.mkdir(parents=True)
    _ = (manifest / "plugin.json").write_text('{"name":"example","version":"1.0.0"}', encoding="utf-8")
    primary = tmp_path / "report.json"
    sidecar = tmp_path / "universal.json"
    _ = primary.write_bytes(b"previous report")
    _ = sidecar.write_bytes(b"previous sidecar")
    calls = 0

    def refused(feature: str, _command: str, request: Callable[[], dict[str, object]], **_kw: object) -> None:
        nonlocal calls
        facts = request()
        assert feature == _FEATURE and cast(list[object], facts["rows"])
        calls += 1

    monkeypatch.setattr(scanner_analyzer_availability, "runtime_answer", refused)
    if entry == "cli":
        code = main(
            [
                "scan",
                str(plugin),
                "--cisco-mcp-scan",
                "off",
                "--cisco-skill-scan",
                "off",
                "--format",
                "json",
                "--output",
                str(primary),
            ]
        )
    else:
        for key, value in {
            "PLUGIN_DIR": str(plugin),
            "MODE": entry.split("-")[1],
            "FORMAT": "json",
            "OUTPUT": str(primary),
            "UNIVERSAL_OUTPUT": str(sidecar),
            "ONLINE": "false",
            "CISCO_SCAN": "off",
            "CISCO_MCP_SCAN": "off",
            "REPORT_TO_HOL": "false",
            "SUBMISSION_ENABLED": "false",
            "UPLOAD_SARIF": "false",
            "PR_COMMENT": "off",
            "PUBLISH_HINT": "false",
            "WRITE_STEP_SUMMARY": "false",
            "GITHUB_EVENT_PATH": "",
            "GITHUB_OUTPUT": str(tmp_path / "outputs.txt"),
        }.items():
            monkeypatch.setenv(key, value)
        code = action_runner.main()

    assert code == 2 and calls == 1
    assert primary.read_bytes() == b"previous report"
    assert sidecar.read_bytes() == b"previous sidecar"
    captured = capsys.readouterr()
    assert "native_scanner_analyzer_availability_unavailable" in captured.err
    assert "Report written" not in captured.out


def test_prior_projection_uses_one_probe_and_preserves_gap_details(monkeypatch: pytest.MonkeyPatch) -> None:
    metadata = {"input_coverage": "skipped", "analyzer_gaps": " z, z, æ ", "analyzers": " β, \u03b1, β "}
    integrations = (
        IntegrationResult("ready", "enabled", "", metadata=metadata),
        IntegrationResult("offline", "unavailable", "", metadata={"analyzers": "a, a"}),
        IntegrationResult("absent", "skipped", "", metadata={"applicability": "not_applicable"}),
    ) * 1400
    scan = ScanResult(95, "A", (), "2026-01-01T00:00:00Z", "example", integrations=integrations)
    calls = 0

    def unavailable(*_args: object, **_kwargs: object) -> None:
        nonlocal calls
        calls += 1

    monkeypatch.setattr(scanner_analyzer_availability, "runtime_answer", unavailable)
    incomplete, gaps, basis = scanner_analyzer_availability.analyzer_availability(scan)
    assert calls == 1 and incomplete == 1400
    assert basis == [("ready", ["\u03b1", "β"]), ("offline", ["a"])] * 1400
    assert (
        gaps
        == [
            {"id": "analyzer_skipped:ready", "kind": "analyzer_skipped", "name": "ready", "status": "partial"},
            {
                "id": "analyzer_failed:ready:z",
                "kind": "analyzer_failed",
                "name": "ready",
                "status": "partial",
                "analyzer": "z",
            },
            {
                "id": "analyzer_failed:ready:æ",
                "kind": "analyzer_failed",
                "name": "ready",
                "status": "partial",
                "analyzer": "æ",
            },
            {
                "id": "analyzer_unavailable:offline",
                "kind": "analyzer_unavailable",
                "name": "offline",
                "status": "unavailable",
                "analyzers": ["a", "a"],
            },
        ]
        * 1400
    )


def test_later_selected_batch_cannot_fall_back(monkeypatch: pytest.MonkeyPatch) -> None:
    scan = ScanResult(
        95,
        "A",
        (),
        "2026-01-01T00:00:00Z",
        "example",
        integrations=(IntegrationResult("offline", "unavailable", ""),) * 4097,
    )
    calls = 0

    def failed_second(
        _feature: str, _command: str, request: Callable[[], dict[str, object]], **_kwargs: object
    ) -> dict[str, object] | None:
        nonlocal calls
        calls += 1
        facts = request()
        if calls == 1:
            return {"schema": facts["schema"], "rows": [[True, True, 0, 2]] * 4096}
        return None

    monkeypatch.setattr(scanner_analyzer_availability, "runtime_answer", failed_second)
    with pytest.raises(scanner_analyzer_availability.NativeAnalyzerAvailabilityError):
        scanner_analyzer_availability.analyzer_availability(scan)
    assert calls == 2


def test_fact_collection_cannot_consume_the_native_capability_probe_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    scan = ScanResult(
        95,
        "A",
        (),
        "2026-01-01T00:00:00Z",
        "example",
        integrations=(IntegrationResult("offline", "unavailable", ""),),
    )
    now = 0.0
    original = scanner_analyzer_availability._input_coverage

    def collect(integration: IntegrationResult) -> int:
        nonlocal now
        now = 11.0
        return original(integration)

    def probe(
        _feature: str, _command: str, request: Callable[[], dict[str, object]], *, deadline: float, **_kwargs: object
    ) -> dict[str, object] | None:
        if now >= deadline:
            return None  # no selected native capability
        facts = request()  # selected capability, deadline exhausted by fact collection
        assert facts["rows"] == [(3, 0, False, False)]
        return {"schema": facts["schema"], "rows": [[True, True, 0, 2]]}

    monkeypatch.setattr(scanner_analyzer_availability.time, "monotonic", lambda: now)
    monkeypatch.setattr(scanner_analyzer_availability, "_input_coverage", collect)
    monkeypatch.setattr(scanner_analyzer_availability, "runtime_answer", probe)
    with pytest.raises(scanner_analyzer_availability.NativeAnalyzerAvailabilityError):
        scanner_analyzer_availability.analyzer_availability(scan)

"""Installed current and previous score decisions use only the selected runtime."""

from __future__ import annotations

import json
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner import score_registry
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.models import ScanResult


def assert_installed_score_decision(
    kind: str, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for name in (
            "score_registry.py",
            "score_decision.py",
            "guard/contracts/data/scanner/public-score-contract.v1.json",
        ):
            assert (package / name).read_bytes() == archive.read("codex_plugin_scanner/" + name)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    features = status.capabilities.features
    assert ("native-scanner-score-decision-v1" in features) == (kind == "current")
    supports_dimensions = "native-scanner-score-dimensions-v1" in features
    result = ScanResult(100, "A", (), "2026-12-30T00:00:00Z", "synthetic")
    coverage: score_registry.ScoreCoverage = {
        "applicableCheckCount": 2,
        "completedCheckCount": 2,
        "integrationCount": 0,
        "incompleteIntegrationCount": 0,
        "pointsCovered": 100,
        "pointsAvailable": 100,
        "coveragePercent": 100,
        "checkCoveragePercent": 100,
        "coverageFingerprint": "c" * 64,
        "analyzerGapCount": 0,
        "analyzerGaps": [],
    }

    def evaluate():
        return score_registry.evaluate_security_score(
            result,
            security_result=None,
            coverage=coverage,
            source_revision="a" * 40,
            package_digest="b" * 64,
            raw_score=100,
            effective_score=100,
            policy_pass=True,
            verify_pass=False,
            runtime_verified=False,
            freshness="fresh",
        )

    with monkeypatch.context() as prior:
        prior.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: None)
        expected = evaluate()
    assert expected["safetyGate"] == "review"
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-score-dimensions", "--stdin"):
            assert Path(path).resolve() == selected_binary
            payload = kwargs["input_text"]
            assert "synthetic" not in payload and "a" * 40 not in payload and "b" * 64 not in payload
            request = json.loads(payload)
            calls.append(request)
        return original(path, args, **kwargs)

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        assert evaluate() == expected
    if supports_dimensions:
        [request] = calls
        assert ("decision" in request) == (kind == "current")
    else:
        assert calls == []

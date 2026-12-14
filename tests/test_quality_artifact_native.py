"""Test quality artifact projection through the public offline submit command."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner import quality_artifact_verification as projection
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.quality_artifact_legacy import (
    _PUBLIC_CHECK_NAMES,
    _PUBLIC_STDIO_CHECKS,
    legacy_shareable_verification,
)
from codex_plugin_scanner.verification_case import RuntimeTrace, VerificationCase, VerificationResult


def _plugin(tmp_path: Path) -> Path:
    target = tmp_path / "demo"
    (target / ".codex-plugin").mkdir(parents=True)
    (target / ".codex-plugin/plugin.json").write_text(
        '{"name":"sample-weather-catalog","version":"1.0.0","description":"Offline public fixture"}',
        encoding="utf-8",
    )
    return target


def _submit_args(target: Path, attestation: Path) -> list[str]:
    return ["submit", str(target), "--min-score", "0", "--attest", str(attestation)]


def _require_native() -> None:
    offered = runtime_offers(projection._FEATURE)
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Installed runtime must expose quality verification projection"
    elif not offered:
        pytest.skip("Matching installed native runtime unavailable")


def test_submit_skips_artifact_after_selected_projection_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plugin = _plugin(tmp_path)
    artifact = tmp_path / "attestation.json"
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])

    def refuse(
        feature: str,
        command: str,
        request: Callable[[], str | None],
        *,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> None:
        assert feature == projection._FEATURE
        assert command == "submit-quality-verification"
        assert request() is not None
        on_dispatch()

    def no_fallback(_result: VerificationResult) -> dict[str, object]:
        pytest.fail("A dispatched refusal must not use compatibility projection")

    monkeypatch.setattr(projection, "runtime_answer", refuse)
    monkeypatch.setattr(projection, "legacy_shareable_verification", no_fallback)
    assert main(_submit_args(plugin, artifact)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Submission artifact not written: native verification summary unavailable.\n"
    assert not artifact.exists()


def test_runtime_preflight_excludes_unrepresentable_wire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verification = VerificationResult(True, (VerificationCase("fixture", "example", True, ""),), ".")
    monkeypatch.setattr(projection, "_MAX_ROWS", 0)
    assert projection._request(verification) is None
    monkeypatch.setattr(projection, "_MAX_ROWS", 1)
    monkeypatch.setattr(projection, "_MAX_WIRE", 5)
    assert projection._request(verification) is None


def test_verification_native_matches_all_legacy_names_and_transports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native()
    marker = "synthetic-transcript-fragment"
    cases = tuple(
        VerificationCase("fixture", name, i % 2 == 0, marker, "schema")
        for i, name in enumerate(
            (
                *sorted(_PUBLIC_CHECK_NAMES),
                *sorted(_PUBLIC_STDIO_CHECKS),
                *(f"{name}:{marker}" for name in sorted(_PUBLIC_STDIO_CHECKS)),
                *(f"{name}:{marker}" for name in sorted(_PUBLIC_CHECK_NAMES)),
                marker,
                f"{marker}:with-colon",
            )
        )
    )
    traces = tuple(
        RuntimeTrace(
            "fixture",
            marker,
            (marker,),
            returncode,
            marker,
            marker,
            transport=transport,
            timed_out=returncode is None,
        )
        for transport, returncode in (("stdio", -9), ("streamable-http", 0), (marker, None), (None, None))
    )
    verification = VerificationResult(False, cases, marker, traces)
    expected = legacy_shareable_verification(verification)
    wire = projection._request(verification)
    assert wire is not None and marker not in wire

    def no_fallback(_result: VerificationResult) -> dict[str, object]:
        pytest.fail("Matching installed native runtime did not serve projection")

    monkeypatch.setattr(projection, "legacy_shareable_verification", no_fallback)
    actual = projection.shareable_verification(verification)
    assert json.dumps(actual) == json.dumps(expected)


def test_installed_submit_artifact_matches_compatibility_projection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native()
    plugin = _plugin(tmp_path)
    legacy_path = tmp_path / "legacy-artifact.json"
    native_path = tmp_path / "native-artifact.json"
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])

    with monkeypatch.context() as patch:
        patch.setattr(projection, "runtime_answer", lambda *_args, **_kwargs: None)
        assert main(_submit_args(plugin, legacy_path)) == 0

    def no_fallback(_result: VerificationResult) -> dict[str, object]:
        pytest.fail("Matching installed runtime did not serve CLI artifact projection")

    monkeypatch.setattr(projection, "legacy_shareable_verification", no_fallback)
    assert main(_submit_args(plugin, native_path)) == 0
    actual = json.loads(native_path.read_text(encoding="utf-8"))
    expected = json.loads(legacy_path.read_text(encoding="utf-8"))
    for field in ("schema_version", "tool_version", "profile", "digest", "policy", "verify"):
        assert actual[field] == expected[field]
    for field in ("score", "effective_score", "raw_score", "grade", "findings_total", "severity_counts"):
        assert actual["scan"][field] == expected["scan"][field]


def test_action_submit_preserves_existing_artifact_on_selected_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from codex_plugin_scanner.action_runner import main as run_action

    plugin = _plugin(tmp_path)
    artifact = tmp_path / "attestation.json"
    artifact.write_text('{"previous":true}', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for key in (
        "GITHUB_EVENT_PATH",
        "GITHUB_OUTPUT",
        "GITHUB_REPOSITORY",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_TOKEN",
    ):
        monkeypatch.delenv(key, raising=False)
    for key, value in {
        "MODE": "submit",
        "PLUGIN_DIR": str(plugin),
        "OUTPUT": str(artifact),
        "ONLINE": "false",
        "WRITE_STEP_SUMMARY": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "SUBMISSION_ENABLED": "false",
        "UPLOAD_SARIF": "false",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
    }.items():
        monkeypatch.setenv(key, value)

    def refuse(*_args: object, on_dispatch: Callable[[], None], **_kwargs: object) -> None:
        on_dispatch()

    monkeypatch.setattr(projection, "runtime_answer", refuse)
    assert run_action() == 2
    assert artifact.read_text(encoding="utf-8") == '{"previous":true}'
    assert "Submission artifact not written: native verification summary unavailable." in capsys.readouterr().err

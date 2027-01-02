"""Unavailable native report owners never emit a successful partial scan."""

from __future__ import annotations

import argparse

import pytest
from codex_plugin_scanner import action_scan_reports, cli
from codex_plugin_scanner.artifact_graph import ArtifactGraphUnavailableError


def unavailable(*_args, **_kwargs):
    raise ArtifactGraphUnavailableError("Synthetic unavailable native report")


def test_scanner_dispatch_reports_native_graph_outage(monkeypatch, capsys):
    from types import SimpleNamespace

    from codex_plugin_scanner.artifact_graph import build_artifact_graph
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.models import ScanResult

    absent = SimpleNamespace(available=False, compatible=False, identity=None, capabilities=None)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: absent)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_kwargs: absent)
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *_a, **_k: pytest.fail("must not dispatch"))
    result = ScanResult(score=100, grade="A", categories=(), timestamp="2026-12-01T00:00:00Z", plugin_dir="example")

    def scan(_args):
        build_artifact_graph(result)
        pytest.fail("an unavailable native graph must not yield a successful scan")

    monkeypatch.setattr(cli, "_run_scan", scan)
    assert cli._dispatch_scanner_command(argparse.Namespace(command="scan"), argparse.ArgumentParser()) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "could not finish" in output.err
    assert "hol-guard doctor --repair" in output.err


def test_action_scan_does_not_publish_incomplete_graph(monkeypatch):
    monkeypatch.setattr(action_scan_reports, "build_json_payload", unavailable)
    with pytest.raises(action_scan_reports.NativeActionReportError, match="Synthetic unavailable native report"):
        action_scan_reports.build_action_scan_payload(None, profile="default", policy_pass=True, raw_score=90)


def test_submission_does_not_publish_incomplete_graph(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from codex_plugin_scanner import quality_artifact

    monkeypatch.setattr(quality_artifact, "serialize_scan_trust", lambda *_: {})
    monkeypatch.setattr(quality_artifact, "build_verification_payload", lambda *_: {})
    monkeypatch.setattr(quality_artifact, "build_universal_result", unavailable)
    with pytest.raises(quality_artifact.QualityArtifactProjectionError, match="Synthetic unavailable native report"):
        quality_artifact.build_quality_artifact(
            tmp_path,
            SimpleNamespace(score=90),
            SimpleNamespace(verify_pass=True),
            SimpleNamespace(policy_pass=True),
            "default",
        )

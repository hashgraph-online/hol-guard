"""One scanner coverage projection supplies the Action summary and every report form."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import guard_coverage_bridge as coverage
from codex_plugin_scanner.action_runner import main
from codex_plugin_scanner.guard.mdm import runtime_request

_FIXTURE = Path(__file__).parent / "fixtures" / "good-plugin"


@pytest.mark.parametrize("output_format", ["json", "markdown", "text"])
@pytest.mark.parametrize("available", [False, True])
def test_action_reuses_selected_coverage_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_format: str, available: bool
) -> None:
    monkeypatch.setenv("PLUGIN_DIR", str(_FIXTURE))
    monkeypatch.setenv("MODE", "scan")
    monkeypatch.setenv("FORMAT", output_format)
    report_path = tmp_path / "report"
    summary_path = tmp_path / "summary"
    json_path = tmp_path / "universal.json"
    monkeypatch.setenv("OUTPUT", str(report_path))
    monkeypatch.setenv("UNIVERSAL_OUTPUT", str(json_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    monkeypatch.setenv("WRITE_STEP_SUMMARY", "true")
    monkeypatch.setenv("MIN_SCORE", "0")
    monkeypatch.setenv("FAIL_ON", "none")
    monkeypatch.setenv("CISCO_SCAN", "off")
    monkeypatch.setenv("CISCO_MCP_SCAN", "off")
    monkeypatch.setenv("CISCO_POLICY", "balanced")
    monkeypatch.setenv("SUBMISSION_ENABLED", "false")
    monkeypatch.setenv("PR_COMMENT", "off")
    monkeypatch.setenv("REPORT_TO_HOL", "false")

    result = SimpleNamespace(
        ecosystems=("codex",), packages=(SimpleNamespace(ecosystem="codex", components=("skills",)),)
    )
    monkeypatch.setattr(coverage, "_project_coverage", coverage._legacy_projection)
    expected = coverage._build_guard_coverage_bridge_compat(result)
    assert expected is not None
    markdown = coverage.guard_coverage_markdown_lines(expected)
    text = coverage.guard_coverage_text_lines(expected)
    original = runtime_request.runtime_answer
    observed = []

    def alternating(feature, command, request, **kwargs):
        if feature != coverage._REPORT_FEATURE:
            return original(feature, command, request, **kwargs)
        observed.append(request())
        # A second invocation would produce the opposite outcome.
        if available != (len(observed) % 2 == 1):
            return None
        return {
            "schema": coverage._REPORT_SCHEMA,
            "report": {"bridge": expected, "markdown": markdown, "text": text},
        }

    monkeypatch.setattr(runtime_request, "runtime_answer", alternating)
    assert main() == 0
    assert observed == [
        {"schema": coverage._REPORT_SCHEMA, "harnesses": [{"harness": 1, "mask": 2}], "detected": 2, "hostless": False}
    ]
    summary = summary_path.read_text()
    output = report_path.read_text()
    payload = json.loads(json_path.read_text())
    actual = payload["guardCoverage"]
    if available:
        assert actual == expected
    else:
        assert actual["harnesses"] == []
        assert actual["detectedSurfaces"] == expected["detectedSurfaces"]
        assert "is unavailable; no host-coverage claims were returned" in actual["boundary"]
    schema = json.loads((Path(__file__).parents[1] / "schemas/scan-result.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(payload)
    assert "## Guard coverage context" in summary
    assert ("is unavailable; no host-coverage claims were returned" in summary) == (not available)
    if output_format == "json":
        assert json.loads(output)["guardCoverage"] == actual
    else:
        assert "Guard coverage context" in output
        assert ("is unavailable; no host-coverage claims were returned" in output) == (not available)

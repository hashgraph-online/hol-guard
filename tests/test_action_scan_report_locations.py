"""Published scan reports keep source locations separate from the runner."""

import json
import shutil
from pathlib import Path

from jsonschema import Draft202012Validator

from codex_plugin_scanner import action_runner
from codex_plugin_scanner.action_scan_reports import build_action_scan_payload, render_action_scan_output
from codex_plugin_scanner.models import Finding, PackageSummary, ScanResult, Severity, build_severity_counts
from codex_plugin_scanner.reporting import build_json_payload

FIXTURES = Path(__file__).parent / "fixtures"
REPORT_SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "scan-result.v1.json"


def test_action_json_report_and_sidecar_use_package_relative_paths(monkeypatch, tmp_path, capsys):
    root = tmp_path.resolve() / "local-runner-marker"
    shutil.copytree(FIXTURES / "good-plugin", root)
    report = root / "result.json"
    sidecar = tmp_path / "sidecar.json"
    for key, value in {
        "PLUGIN_DIR": str(root),
        "MODE": "scan",
        "FORMAT": "json",
        "OUTPUT": str(report),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "MIN_SCORE": "0",
        "FAIL_ON": "none",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "ONLINE": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "false",
        "GITHUB_OUTPUT": str(tmp_path / "outputs.txt"),
        "GITHUB_EVENT_PATH": "",
    }.items():
        monkeypatch.setenv(key, value)

    assert action_runner.main() == 0
    assert "local-runner-marker" not in capsys.readouterr().out
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    for path in (report, sidecar):
        payload_text = path.read_text(encoding="utf-8")
        payload = json.loads(payload_text)
        Draft202012Validator(schema).validate(payload)
        assert "local-runner-marker" not in payload_text
        assert payload["pluginDir"] == "."
        assert payload["packages"][0]["rootPath"] == "."
        assert payload["packages"][0]["manifestPath"] == ".codex-plugin/plugin.json"


def test_action_report_paths_keep_in_tree_findings_and_evidence(tmp_path):
    workspace = tmp_path.resolve() / "local-runner-marker" / "checkout"
    root = workspace / "packages" / "weather"
    findings = (
        Finding("IN_TREE", Severity.HIGH, "security", "In tree", "Fixture", file_path=str(root / "src" / "app.py")),
        Finding(
            "OUTSIDE", Severity.HIGH, "security", "Outside tree", "Fixture", file_path=str(tmp_path / "private.py")
        ),
    )
    result = ScanResult(
        90,
        "A",
        (),
        "2026-11-30T00:00:00Z",
        str(root),
        findings=findings,
        severity_counts=build_severity_counts(findings),
        packages=(PackageSummary("codex", "plugin", str(root), str(root / ".codex-plugin" / "plugin.json")),),
    )
    args = {"profile": "default", "policy_pass": True, "raw_score": result.score}

    original = build_json_payload(result, **args)
    portable = build_action_scan_payload(result, **args)
    assert portable["universal"] == original["universal"]
    assert [finding["filePath"] for finding in portable["findings"]] == ["src/app.py", None]
    assert portable["findings"][1]["explanation"]["evidenceLocation"] == {}
    assert original["pluginDir"] == str(root)

    original["pluginDir"] = r"C:\old-runner-marker\checkout"
    original["findings"][0]["filePath"] = r"C:\old-runner-marker\checkout\src\app.py"
    original["findings"].append(
        {"ruleId": "RESOLVED", "severity": "low", "filePath": r"C:\old-runner-marker\checkout\src\retired.py"}
    )
    diff = build_action_scan_payload(result, release_baseline=original, **args)["releaseDiff"]
    assert diff["findings"]["new"] == []
    assert diff["findings"]["resolved"][0]["filePath"] == "src/retired.py"
    assert "old-runner-marker" not in json.dumps(diff)

    sarif = json.loads(render_action_scan_output(result, output_format="sarif", workspace=str(workspace), **args))
    findings_sarif = sarif["runs"][0]["results"]
    location = findings_sarif[0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert location["uri"] == "packages/weather/src/app.py"
    assert "locations" not in findings_sarif[1]
    for output_format in ("text", "markdown"):
        rendered = render_action_scan_output(result, output_format=output_format, **args)
        assert "local-runner-marker" not in rendered
        assert "private.py" not in rendered

"""Published scan reports keep source locations separate from the runner."""

import json
import os
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import action_runner
from codex_plugin_scanner.action_scan_reports import build_action_scan_payload, render_action_scan_output
from codex_plugin_scanner.models import Finding, PackageSummary, ScanResult, Severity, build_severity_counts
from codex_plugin_scanner.reporting import build_json_payload

FIXTURES = Path(__file__).parent / "fixtures"
REPORT_SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "scan-result.v1.json"


@pytest.mark.parametrize(
    ("setting", "content", "hint"),
    [
        ("CONFIG", "[invalid", "scanner config"),
        ("BASELINE", "[invalid", "baseline"),
        ("BASELINE", b"\xff", "baseline"),
        ("DIFF_BASE", None, "Could not read DIFF_BASE"),
        ("DIFF_BASE", "[]", "must contain a JSON object"),
    ],
)
def test_action_input_errors_keep_local_paths_out_of_logs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    setting: str,
    content: str | bytes | None,
    hint: str,
) -> None:
    path = tmp_path / "private-input-marker"
    if content is not None:
        _ = path.write_bytes(content if isinstance(content, bytes) else content.encode())
    outputs = tmp_path / "outputs"
    for key, value in {
        "PLUGIN_DIR": str(FIXTURES / "good-plugin"),
        "MODE": "scan",
        "TRUST_REPOSITORY_POLICY": "true",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "PR_COMMENT": "off",
        "WRITE_STEP_SUMMARY": "false",
        "GITHUB_OUTPUT": str(outputs),
        setting: str(path),
    }.items():
        monkeypatch.setenv(key, value)
    assert action_runner.main() == 1
    logs = capsys.readouterr()
    assert hint in logs.err
    assert path.name not in logs.err + logs.out
    assert "action_exit_code=1" in outputs.read_text(encoding="utf-8")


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
    original["findings"].append(
        {"ruleId": "IN_TREE", "severity": "high", "filePath": r"C:\old-runner-marker\private.py"}
    )
    diff = build_action_scan_payload(result, release_baseline=original, **args)["releaseDiff"]
    assert diff["findings"]["new"] == []
    assert [(finding["ruleId"], finding["filePath"]) for finding in diff["findings"]["resolved"]] == [
        ("IN_TREE", None),
        ("RESOLVED", "src/retired.py"),
    ]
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX filenames can contain literal colons and backslashes")
def test_posix_report_paths_preserve_native_filename_characters(tmp_path):
    root = tmp_path / "checkout"
    paths = ("docs:old/tool", r"notes\..\examples/tool", "../private.py", r"C:\runner-marker\secret.py")
    findings = tuple(
        Finding(f"RULE_{index}", Severity.HIGH, "security", "Fixture", "Fixture", file_path=path)
        for index, path in enumerate(paths)
    )
    result = ScanResult(90, "A", (), "2026-11-30T00:00:00Z", str(root), findings=findings)
    args = {"profile": "default", "policy_pass": True, "raw_score": result.score}
    baseline = build_json_payload(result, **args)
    baseline["pluginDir"] = r"D:\archived\scan"
    baseline["universal"] = {
        **baseline["universal"],
        "findings": [{"ruleId": "OLD", "severity": "low", "filePath": r"D:\archived\scan\old\tool"}],
    }

    payload = build_action_scan_payload(result, release_baseline=baseline, **args)
    assert [item["filePath"] for item in payload["findings"]] == [*paths[:2], None, None]
    assert [item["filePath"] for item in payload["releaseDiff"]["findings"]["new"]] == [*paths[:2], None, None]
    assert payload["releaseDiff"]["findings"]["resolved"][0]["filePath"] == "old/tool"
    sarif = json.loads(render_action_scan_output(result, output_format="sarif", **args))
    sarif_uris = [
        location["physicalLocation"]["artifactLocation"]["uri"]
        for finding in sarif["runs"][0]["results"]
        for location in finding.get("locations", [])
    ]
    assert sarif_uris == ["docs%3Aold/tool", "notes%5C..%5Cexamples/tool"]


def test_sarif_encodes_filename_bytes_and_keeps_findings_with_unsupported_locations(tmp_path):
    paths = ("résumé.py", "filename-\udcff", "unsupported-\ud800")
    findings = tuple(
        Finding(f"RULE_{index}", Severity.HIGH, "security", "Fixture", "Fixture", file_path=path)
        for index, path in enumerate(paths)
    )
    result = ScanResult(90, "A", (), "2026-11-30T00:00:00Z", str(tmp_path), findings=findings)

    output = render_action_scan_output(result, output_format="sarif", profile="default", policy_pass=True, raw_score=90)
    entries = json.loads(output)["runs"][0]["results"]
    assert [finding["ruleId"] for finding in entries] == ["RULE_0", "RULE_1", "RULE_2"]
    assert entries[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "r%C3%A9sum%C3%A9.py"
    assert entries[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "filename-%FF"
    assert "locations" not in entries[2]


@pytest.mark.parametrize(
    ("rule", "path", "guidance", "unsafe_example"),
    [
        (
            "HARDCODED_SECRET",
            "src/config.py",
            "Revoke and rotate the exposed credential",
            "a real API token",
        ),
        (
            "MCP_CREDENTIAL_PATH_ACCESS",
            ".mcp.json",
            "Use a dedicated credential scoped to the service",
            "your personal SSH private key",
        ),
        (
            "GITHUB_ACTION_UNPINNED",
            ".github/workflows/ci.yml",
            "reviewed full 40-character commit SHA",
            "a mutable branch or version tag",
        ),
        (
            "PLUGIN_JSON_INVALID",
            "plugin.json",
            "Correct the JSON syntax at the reported location",
            "a trailing comma",
        ),
        (
            "MARKETPLACE_POLICY_FIELDS_MISSING",
            "marketplace.json",
            "policy.authentication",
            "only the installation policy",
        ),
        (
            "NPM_DEPENDENCY_INSTALL_SCRIPTS",
            "package-lock.json",
            "hasInstallScript",
            "only the root package",
        ),
        (
            "SKILL_LOCAL_REFERENCE_UNAVAILABLE",
            "skills/digest/SKILL.md",
            "Bundle the referenced file inside the skill directory",
            "without including it in the skill bundle",
        ),
    ],
)
def test_action_reports_include_specific_remediation(tmp_path, rule, path, guidance, unsafe_example):
    finding = Finding(rule, Severity.HIGH, "security", "Fixture", "Fixture", file_path=path, line_number=7)
    result = ScanResult(90, "A", (), "2026-11-30T00:00:00Z", str(tmp_path), findings=(finding,))
    options = {"profile": "default", "policy_pass": True, "raw_score": result.score}

    payload = build_action_scan_payload(result, **options)
    explanation = payload["findings"][0]["explanation"]
    assert guidance in explanation["safeExample"]
    assert unsafe_example in explanation["dangerousExample"]
    assert explanation["evidenceLocation"] == {"filePath": path, "lineNumber": 7}

    markdown = render_action_scan_output(result, output_format="markdown", **options)
    assert guidance in markdown
    assert f"{path}:7" in markdown

    sarif = json.loads(render_action_scan_output(result, output_format="sarif", **options))
    run = sarif["runs"][0]
    assert guidance in run["tool"]["driver"]["rules"][0]["help"]["text"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 7

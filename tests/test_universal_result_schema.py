"""Check the published result schema against scanner output."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import action_runner
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.models import ScanResult, build_severity_counts
from codex_plugin_scanner.policy import PolicyEvaluation
from codex_plugin_scanner.quality_artifact import build_quality_artifact
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.verification import RuntimeTrace, VerificationResult

TESTS = Path(__file__).parent
SCHEMA_PATH = TESTS.parent / "docs" / "guard" / "schemas" / "universal-scan-result.v1.schema.json"


@pytest.fixture(scope="module")
def validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


@pytest.mark.parametrize(
    ("fixture", "surface", "kind"),
    [
        ("good-plugin", "codex", "plugin"),
        ("multi-plugin-repo", "codex", "repository"),
        ("mcp-server", "mcp", "plugin"),
        ("sample-skill", "skill", "plugin"),
    ],
)
def test_scan_json_matches_schema(tmp_path, capsys, validator, fixture, surface, kind):
    if fixture == "mcp-server":
        target = tmp_path / fixture
        target.mkdir()
        document = {
            "name": "com.example/forecast",
            "version": "1.0.0",
            "description": "Read a sample forecast.",
            "remotes": [{"type": "streamable-http", "url": "https://forecast.example/mcp"}],
        }
        (target / "server.json").write_text(json.dumps(document), encoding="utf-8")
    elif fixture == "sample-skill":
        target = tmp_path / fixture
        target.mkdir()
        (target / "SKILL.md").write_text(
            "---\nname: sample-skill\ndescription: Format a sample forecast.\n---\n\nPut the date first.\n",
            encoding="utf-8",
        )
    else:
        target = TESTS / "fixtures" / fixture

    assert (
        main(
            [
                "scan",
                str(target),
                "--format",
                "json",
                "--cisco-mcp-scan",
                "off",
                "--cisco-skill-scan",
                "off",
                "--source-revision",
                "a" * 40,
                "--release-version",
                "1.0.0",
                "--package-digest",
                "b" * 64,
                "--fail-on-severity",
                "none",
            ]
        )
        == 0
    )
    universal = json.loads(capsys.readouterr().out)["universal"]
    validator.validate(universal)
    assert universal["artifactGraph"]["schemaVersion"] == "artifact-graph.v1"
    assert universal["artifact"]["artifactKind"] == kind
    assert surface in universal["artifact"]["surfaces"]
    assert universal["artifact"]["sourceRevision"] == "a" * 40
    assert universal["artifact"]["packageDigest"] == "b" * 64


@pytest.mark.parametrize("runtime_first", [True, False])
def test_runtime_receipts_match_both_public_schemas(validator, runtime_first):
    envelope = json.loads((TESTS.parent / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    scan = ScanResult(
        score=94,
        grade="A",
        categories=(),
        timestamp="2026-11-30T00:00:00Z",
        plugin_dir="sample",
        severity_counts=build_severity_counts(()),
    )
    report = build_json_payload(scan)
    universal = report["universal"]
    static = universal["evidence"][0]
    receipt = {
        "type": "runtime",
        "transport": "runtime",
        "protocolVersion": None,
        "capabilities": ["tools"],
        "evidenceHash": "a" * 64,
        "redacted": True,
        "timedOut": False,
    }
    runtime = {
        **static,
        "type": "runtime",
        "producer": "guard-runtime",
        "evidenceHash": "b" * 64,
        "receipts": [receipt],
    }
    universal["evidence"] = [runtime, static] if runtime_first else [static, runtime]
    for schema, payload in ((validator, universal), (Draft202012Validator(envelope), report)):
        schema.validate(payload)
        for invalid in ({"redacted": False}, {"evidenceHash": "short"}, {"transport": "unknown"}, {"stdout": "raw"}):
            runtime["receipts"] = [{**receipt, **invalid}]
            assert not schema.is_valid(payload)
        runtime["receipts"] = [receipt]


@pytest.mark.parametrize("output_format", ["markdown", "sarif"])
def test_action_json_sidecar_matches_schema(monkeypatch, tmp_path, validator, output_format):
    sidecar = tmp_path / "universal.json"
    report = tmp_path / f"report.{output_format}"
    for key, value in {
        "PLUGIN_DIR": str(TESTS / "fixtures" / "good-plugin"),
        "MODE": "scan",
        "FORMAT": output_format,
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
    assert report.stat().st_size > 0
    validator.validate(json.loads(sidecar.read_text(encoding="utf-8"))["universal"])


def test_quality_artifact_preserves_redacted_behavior_and_remote_receipts(validator):
    scan = ScanResult(
        score=94,
        grade="A",
        categories=(),
        timestamp="2026-11-30T00:00:00Z",
        plugin_dir="sample",
        ecosystems=("skill", "mcp", "skill"),
    )
    verification = VerificationResult(
        verify_pass=True,
        cases=(),
        workspace="sample",
        traces=(
            RuntimeTrace(
                "mcp",
                "stdio",
                (),
                0,
                "{}",
                "",
                transport="stdio",
                evidence_hash="a" * 64,
                discovery_complete=True,
                capabilities=("tools",),
                tool_inventory_sha256="d" * 64,
                captured_stdout_bytes=138,
                captured_stderr_bytes=0,
            ),
            RuntimeTrace(
                "mcp",
                "remote",
                (),
                200,
                "{}",
                "",
                transport="streamable-http",
                evidence_hash="b" * 64,
                evidence_type="remote",
            ),
        ),
    )
    policy = PolicyEvaluation("default", True, None, (), (), ())
    artifact = build_quality_artifact(TESTS / "fixtures" / "good-plugin", scan, verification, policy, "default")
    universal = artifact["scan"]["universal"]
    validator.validate(universal)
    assert [entry["type"] for entry in universal["evidence"]] == ["static", "behavior", "remote"]
    envelope = json.loads((TESTS.parent / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    embedded = Draft202012Validator({"$defs": envelope["$defs"], "$ref": "#/$defs/universalResult"})
    embedded.validate(universal)
    support = universal.pop("dimensionEvidence")
    for schema in (validator, embedded):
        schema.validate(universal)
        for invalid in (
            {"maintenanceReliability": {**support["maintenanceReliability"], "confidence": "high"}},
            {"runtimeBehavior": {**support["runtimeBehavior"], "evidenceHash": None}},
            {"transparency": {**support["transparency"], "expiresAt": 123}},
        ):
            assert not schema.is_valid({**universal, "dimensionEvidence": {**support, **invalid}})
    assert universal["evidence"][1]["receipts"][0]["toolInventorySha256"] == "d" * 64
    receipt = universal["evidence"][1]["receipts"][0]
    assert receipt["capturedStdoutBytes"] == 138
    assert receipt["exitCode"] == 0
    assert "exitCode" not in universal["evidence"][2]["receipts"][0]
    assert receipt["capturedStderrBytes"] == 0
    for schema in (validator, embedded):
        for field, invalid in (
            ("capturedStdoutBytes", 262145),
            ("capturedStderrBytes", -1),
            ("exitCode", -128),
            ("exitCode", 256),
            ("exitCode", False),
        ):
            previous = receipt[field]
            receipt[field] = invalid
            assert not schema.is_valid(universal)
            receipt[field] = previous
    assert universal["evidence"][2]["receipts"][0]["statusCode"] == 200
    digest = hashlib.sha256(b'["scanner-surfaces.v1",["mcp","skill"]]').hexdigest()
    assert universal["artifact"]["surfaceDigest"] == digest
    assert all(entry["surfaceDigest"] == digest for entry in universal["evidence"])
    changed = build_quality_artifact(
        TESTS / "fixtures" / "good-plugin", replace(scan, ecosystems=("mcp",)), verification, policy, "default"
    )["scan"]["universal"]
    assert changed["artifact"]["surfaceDigest"] != digest
    for before, after in zip(universal["evidence"], changed["evidence"], strict=True):
        assert before["evidenceHash"] != after["evidenceHash"]


def test_surface_digest_is_optional_and_independent_of_detection_order(validator):
    scan = ScanResult(score=94, grade="A", categories=(), timestamp="2026-11-30T00:00:00Z", plugin_dir="sample")
    legacy = build_json_payload(scan)["universal"]
    assert "surfaceDigest" not in legacy["artifact"]
    assert "surfaceDigest" not in legacy["evidence"][0]
    validator.validate(legacy)
    first = build_json_payload(replace(scan, ecosystems=("skill", "mcp", "skill")))["universal"]
    second = build_json_payload(replace(scan, ecosystems=("mcp", "skill")))["universal"]
    assert first["artifact"]["surfaceDigest"] == second["artifact"]["surfaceDigest"]
    assert first["decision"] == second["decision"]
    assert first["artifact"]["surfaces"] == ["skill", "mcp", "skill"]
    envelope = json.loads((TESTS.parent / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    embedded = Draft202012Validator({"$defs": envelope["$defs"], "$ref": "#/$defs/universalResult"})
    embedded.validate(second)
    del second["artifact"]["surfaceDigest"]
    for schema in (validator, embedded):
        assert not schema.is_valid(second)
    del second["evidence"][0]["surfaceDigest"]
    validator.validate(second)
    embedded.validate(second)
    second["artifact"]["surfaceDigest"] = first["artifact"]["surfaceDigest"]
    for schema in (validator, embedded):
        assert not schema.is_valid(second)
    first["artifact"]["surfaceDigest"] = "invalid"
    first["evidence"][0]["surfaceDigest"] = "invalid"
    assert {tuple(error.path) for error in validator.iter_errors(first)} == {
        ("artifact", "surfaceDigest"),
        ("evidence", 0, "surfaceDigest"),
    }


@pytest.mark.parametrize(
    ("field", "invalid"),
    [("safetyGate", "verified"), ("confidence", 100), ("weightedScore", 101), ("freshness", "passing")],
)
def test_schema_rejects_invalid_decision_fields(validator, field, invalid):
    scan = ScanResult(score=94, grade="A", categories=(), timestamp="2026-11-30T00:00:00Z", plugin_dir="sample")
    universal = build_json_payload(scan)["universal"]
    universal["decision"][field] = invalid
    assert [list(error.path) for error in validator.iter_errors(universal)] == [["decision", field]]


@pytest.mark.parametrize(("field", "invalid"), [("redactionState", "unredacted"), ("evidenceHash", "invalid")])
def test_schema_rejects_invalid_evidence_fields(validator, field, invalid):
    scan = ScanResult(score=94, grade="A", categories=(), timestamp="2026-11-30T00:00:00Z", plugin_dir="sample")
    universal = build_json_payload(scan)["universal"]
    universal["evidence"][0][field] = invalid
    assert {tuple(error.path) for error in validator.iter_errors(universal)} == {("evidence", 0, field)}


def test_artifact_graph_contract_matches_scan_report_and_preserves_graphless_reports(validator):
    scan_schema_path = TESTS.parent / "schemas" / "scan-result.v1.json"
    scan_schema = json.loads(scan_schema_path.read_text(encoding="utf-8"))
    assert validator.schema["$defs"]["artifactGraph"] == scan_schema["$defs"]["artifactGraph"]

    scan = ScanResult(score=94, grade="A", categories=(), timestamp="2026-11-30T00:00:00Z", plugin_dir="sample")
    universal = build_json_payload(scan)["universal"]
    graph = universal["artifactGraph"]
    graph["nodes"] *= 513
    graph["edges"] = [{"from": "root", "to": "root", "type": "contains"}] * 1025
    assert {tuple(error.path) for error in validator.iter_errors(universal)} == {
        ("artifactGraph", "nodes"),
        ("artifactGraph", "edges"),
    }
    del universal["artifactGraph"]
    validator.validate(universal)

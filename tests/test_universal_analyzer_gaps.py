"""Universal result analyzer-gap coverage."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from jsonschema import validate

from codex_plugin_scanner.models import (
    CategoryResult,
    CheckResult,
    IntegrationResult,
    ScanResult,
    build_severity_counts,
)
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.universal_result import build_universal_result


def _result(*integrations: IntegrationResult) -> ScanResult:
    return ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult("Security", (CheckResult("manifest", True, 10, 10, "ok"),)),),
        timestamp="2026-01-01T00:00:00+00:00",
        plugin_dir="/tmp/plugin",
        integrations=integrations,
        scope="plugin",
        packages=(),
        severity_counts=build_severity_counts(()),
    )


@pytest.mark.parametrize("coverage", ["skipped", "incomplete", "complete", "unsupported_host", ""])
def test_enabled_analyzer_with_partial_input_needs_review(coverage: str) -> None:
    integration = IntegrationResult("static", "enabled", "Finished", metadata={"input_coverage": coverage})
    result = build_universal_result(
        _result(integration),
        profile="balanced",
        policy_pass=True,
        verify_pass=True,
        raw_score=100,
        effective_score=100,
        source_revision="a" * 40,
        now=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    decision = result["decision"]
    assert decision["safetyGate"] == ("pass" if coverage == "complete" else "review")
    assert ("analyzer_coverage_incomplete" in decision["reasonCodes"]) == (coverage != "complete")
    assert decision["securityScore"] == 100


@pytest.mark.parametrize(
    ("status", "metadata", "gap"),
    [
        ("not_applicable", {}, None),
        ("not_applicable", {"applicability": "applies"}, "analyzer_incomplete"),
        (None, {}, "analyzer_incomplete"),
        (False, {}, "analyzer_incomplete"),
        ("completed", None, "analyzer_incomplete"),
        ("enabled", {"applicability": []}, "analyzer_incomplete"),
        ("skipped", {"applicability": "not_applicable"}, None),
        ("failed", {"applicability": "not_applicable"}, "analyzer_failed"),
        ("cancelled", {"applicability": "not_applicable"}, "analyzer_incomplete"),
        ("skipped", {"applicability": "not_applicable", "analyzer_gaps": "parser"}, "analyzer_failed"),
        ("completed", {"input_coverage": " COMPLETE "}, None),
        ("completed", {"input_coverage": None}, "analyzer_incomplete"),
        ("completed", {"analyzer_gaps": " , "}, "analyzer_failed"),
        ("completed", {"analyzer_gaps": "parser, parser"}, "analyzer_failed"),
        ("not_applicable", {"analyzer_gaps": ["parser"]}, "analyzer_failed"),
    ],
)
def test_applicability_cannot_hide_failed_checks(status: str, metadata: dict[str, str], gap: str | None) -> None:
    result = build_universal_result(
        _result(IntegrationResult("static", status, "Finished", metadata=metadata)),
        profile="balanced",
        policy_pass=True,
        verify_pass=True,
        raw_score=100,
        effective_score=100,
        source_revision="a" * 40,
        now=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    assert [item["kind"] for item in result["coverage"]["analyzerGaps"]] == ([gap] if gap else [])
    assert result["decision"]["safetyGate"] == ("review" if gap else "pass")


@pytest.mark.parametrize("status", ["not_applicable", "skipped"])
def test_nonempty_findings_conflict_with_an_exemption(status: str) -> None:
    check = IntegrationResult("local", status, "Skipped", 1, {"applicability": "not_applicable"})
    payload = build_json_payload(_result(check))
    assert payload["summary"]["integrations"][0]["metadata"]["input_coverage"] == "incomplete"
    assert payload["universal"]["coverage"]["analyzerGapCount"] == 1
    assert payload["universal"]["decision"]["safetyGate"] == "review"


def test_universal_result_exposes_analyzer_gaps_without_local_paths() -> None:
    result = build_universal_result(
        _result(
            IntegrationResult(
                name="cisco-mcp-scanner",
                status="unavailable",
                message="analyzer is not installed",
                metadata={"analyzers": "protocol,policy"},
            ),
            IntegrationResult(
                name="cisco-skill-scanner",
                status="skipped",
                message="not applicable",
                metadata={"applicability": "not_applicable"},
            ),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=100,
        effective_score=100,
        source_revision="abc123",
        now=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )

    coverage = result["coverage"]
    assert coverage["analyzerGapCount"] == 1
    assert coverage["analyzerGaps"] == [
        {
            "id": "analyzer_unavailable:cisco-mcp-scanner",
            "kind": "analyzer_unavailable",
            "name": "cisco-mcp-scanner",
            "status": "unavailable",
            "analyzers": ["protocol", "policy"],
        }
    ]
    assert "/tmp/plugin" not in str(result)


def test_universal_result_classifies_timeout_and_failure_gaps() -> None:
    result = build_universal_result(
        _result(
            IntegrationResult(name="remote", status="timed_out", message="timeout"),
            IntegrationResult(name="local", status="failed", message="failed"),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=80,
        effective_score=80,
        source_revision="abc123",
    )

    gaps = result["coverage"]["analyzerGaps"]
    assert [gap["kind"] for gap in gaps] == ["analyzer_timeout", "analyzer_failed"]


def test_universal_result_exposes_partial_analyzer_failures() -> None:
    result = build_universal_result(
        _result(
            IntegrationResult(
                name="cisco-mcp-scanner",
                status="enabled",
                message="one analyzer failed",
                metadata={"analyzers": "policy", "analyzer_gaps": "protocol"},
            ),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=80,
        effective_score=80,
        source_revision="abc123",
    )

    assert result["coverage"]["analyzerGaps"] == [
        {
            "id": "analyzer_failed:cisco-mcp-scanner:protocol",
            "kind": "analyzer_failed",
            "name": "cisco-mcp-scanner",
            "status": "partial",
            "analyzer": "protocol",
        }
    ]


def test_partial_analyzer_gap_requires_review_even_with_successful_discovery() -> None:
    result = build_universal_result(
        _result(
            IntegrationResult(
                name="cisco-mcp-scanner",
                status="enabled",
                message="one analyzer failed",
                metadata={"analyzers": "policy", "analyzer_gaps": "protocol"},
            ),
        ),
        profile="balanced",
        policy_pass=True,
        verify_pass=True,
        raw_score=100,
        effective_score=100,
        source_revision="a" * 40,
        package_digest="sha256:" + "b" * 64,
        now=datetime(2026, 1, 2, tzinfo=timezone.utc),
        verification={
            "verify_pass": True,
            "traces": [
                {
                    "evidenceType": "behavior",
                    "transport": "stdio",
                    "discoveryComplete": True,
                    "evidenceHash": "a" * 64,
                    "redacted": True,
                    "timed_out": False,
                    "returncode": 0,
                }
            ],
        },
    )

    assert result["decision"]["confidence"] == "medium"
    assert result["decision"]["scoreDimensions"]["runtimeBehavior"]["score"] == 100
    assert result["decision"]["safetyGate"] == "review"
    assert result["decision"]["tier"] == "reviewed"
    assert "analyzer_coverage_incomplete" in result["decision"]["reasonCodes"]


def test_analyzer_gap_fields_match_the_public_scan_schema() -> None:
    payload = build_json_payload(
        _result(IntegrationResult(name="mcp", status="unavailable", message="missing")),
        source_revision="abc123",
    )
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "scan-result.v1.json"
    validate(instance=payload, schema=json.loads(schema_path.read_text(encoding="utf-8")))

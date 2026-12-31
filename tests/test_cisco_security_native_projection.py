"""Verify complete Cisco skill/MCP severity and coverage projections without raw findings."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from codex_plugin_scanner.checks import cisco_security_projection as projection
from codex_plugin_scanner.checks.manifest_native import NativeManifestValidationError
from codex_plugin_scanner.integrations.cisco_mcp_scanner import CiscoMcpScanSummary
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus, CiscoSkillScanSummary
from codex_plugin_scanner.models import Finding, Severity


def summary_for(kind: str):
    findings = tuple(
        Finding(
            f"SYNTHETIC-{i}",
            severity,
            "skill-security",
            "PRIVATE title",
            "PRIVATE description",
            file_path="PRIVATE path",
            source="synthetic",
        )
        for i, severity in enumerate((Severity.HIGH, Severity.LOW, Severity.CRITICAL, Severity.MEDIUM))
    )
    common = dict(
        status=CiscoIntegrationStatus.ENABLED,
        message="PRIVATE summary",
        findings=findings,
        analyzers_used=(),
        total_findings=4,
        findings_by_severity={},
        analyzer_gaps=("PRIVATE gap",),
    )
    if kind == "skill":
        return CiscoSkillScanSummary(
            **common, skills_scanned=2, skills_skipped=("PRIVATE skip",), policy_name="synthetic"
        )
    return CiscoMcpScanSummary(**common, targets_scanned=2, skipped_inputs=True)


@pytest.mark.parametrize("kind", ["skill", "mcp"])
@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "honest",
        "no_dispatch",
        "lost",
        "wrong_hash",
        "state",
        "drop",
        "reverse",
        "severity",
        "bool_severity",
        "complete",
        "extra",
        "invalid_number",
    ],
)
def test_native_cisco_summary_is_bound_to_facts_not_private_text(monkeypatch, kind, mode):
    summary = summary_for(kind)
    calls = 0

    def answer(feature, command, request, **kwargs):
        nonlocal calls
        calls += 1
        assert feature == projection.FEATURE and command == projection.COMMAND
        assert kwargs["timeout_seconds"] == 5 and kwargs["status_timeout_seconds"] == 5
        if mode == "prior":
            return None
        wire = request()
        assert "PRIVATE" not in wire and "synthetic" not in wire
        assert json.loads(wire)["facts"] == {
            "kind": kind,
            "status": "enabled",
            "required": True,
            "scanned": 2,
            "skipped": 1,
            "gaps": True,
            "total": 4,
            "ranks": [4, 2, 5, 3],
        }
        if mode == "no_dispatch":
            return None
        kwargs["on_dispatch"]()
        if mode == "lost":
            return None
        result = {
            "states": ["available", "elevated", "skipped" if kind == "skill" else "analyzed"],
            "elevated": [0, 2, 3],
            "severity": 5,
            "completed": False,
        }
        reply = {
            "schema": "guard.scanner-cisco-security.v1",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "projection": result,
        }
        if mode == "wrong_hash":
            reply["request_sha256"] = "0" * 64
        elif mode == "state":
            result["states"][1] = "clean"
        elif mode == "drop":
            result["elevated"].pop()
        elif mode == "reverse":
            result["elevated"].reverse()
        elif mode == "severity":
            result["severity"] = 4
        elif mode == "bool_severity":
            result["severity"] = True
        elif mode == "complete":
            result["completed"] = True
        elif mode == "extra":
            result["extra"] = "synthetic"
        elif mode == "invalid_number":
            result["severity"] = float("nan")
        return reply

    monkeypatch.setattr(projection, "runtime_answer", answer)
    if mode in ("honest", "prior"):
        result = projection.cisco_checks(kind, summary, "on")
        assert result == projection.cisco_checks(kind, summary, "on", native=False)
        assert [check.points for check in result] == ([3, 0, 0] if kind == "skill" else [3, 0, 3])
        assert result[1].findings == (
            tuple(summary.findings[i] for i in (0, 2, 3)) if kind == "skill" else summary.findings
        )
        assert not result[1].completed
    else:
        with pytest.raises(NativeManifestValidationError):
            projection.cisco_checks(kind, summary, "on")
    assert calls == 1


@pytest.mark.parametrize("kind", ["skill", "mcp"])
def test_no_analyzer_evidence_does_not_start_native_process(kind, monkeypatch):
    initial = summary_for(kind)
    summary = replace(
        initial,
        status=CiscoIntegrationStatus.SKIPPED,
        findings=(),
        total_findings=0,
        analyzer_gaps=(),
        **(
            {"skills_skipped": (), "skills_scanned": 0}
            if kind == "skill"
            else {"skipped_inputs": False, "targets_scanned": 0}
        ),
    )
    monkeypatch.setattr(projection, "runtime_answer", lambda *_a, **_k: pytest.fail("No evidence, no dispatch"))
    assert all(not c.applicable and c.passed for c in projection.cisco_checks(kind, summary, "off"))


def test_oversized_observations_preserve_prior_scoring(monkeypatch):
    initial = summary_for("skill")
    summary = replace(initial, findings=(initial.findings[0],) * 2049, total_findings=2049)
    monkeypatch.setattr(projection, "runtime_answer", lambda *_a, **_k: pytest.fail("Bounded request exceeded"))
    assert projection.cisco_checks("skill", summary, "on") == projection.cisco_checks(
        "skill", summary, "on", native=False
    )

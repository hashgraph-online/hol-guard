"""Tests for submission artifact generation."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from codex_plugin_scanner.models import ScanResult, build_severity_counts
from codex_plugin_scanner.policy import PolicyEvaluation
from codex_plugin_scanner.quality_artifact import _digest_plugin, build_quality_artifact
from codex_plugin_scanner.verification import (
    RuntimeTrace,
    VerificationCase,
    VerificationResult,
    build_verification_payload,
)


def test_digest_plugin_ignores_internal_git_state(tmp_path: Path):
    (tmp_path / "plugin.json").write_text(
        '{"name":"demo-plugin","version":"1.0.0","description":"demo"}',
        encoding="utf-8",
    )
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    first = _digest_plugin(tmp_path)

    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/feature\n", encoding="utf-8")
    second = _digest_plugin(tmp_path)

    assert first["value"] == second["value"]
    assert first["included_files"] == 1
    assert second["included_files"] == 1


def test_shareable_quality_artifact_omits_local_verification_diagnostics(tmp_path: Path):
    marker = "synthetic-local-diagnostic"
    workspace = f"/private/{marker}/workspace"
    scan = ScanResult(94, "A", (), "2026-11-30T00:00:00Z", workspace, severity_counts=build_severity_counts(()))
    verification = VerificationResult(
        verify_pass=True,
        cases=(
            VerificationCase("mcp", f"stdio launch:{marker}", True, workspace),
            VerificationCase("mcp", "remote list", False, workspace, "schema"),
            VerificationCase("mcp", "server registry", False, workspace, "schema"),
        ),
        workspace=workspace,
        traces=(
            RuntimeTrace(
                "mcp",
                marker,
                (workspace, marker),
                0,
                marker,
                marker,
                transport="stdio",
                protocol_version="2025-11-25",
                evidence_hash="a" * 64,
            ),
        ),
    )
    policy = PolicyEvaluation("default", True, None, (), (), ())

    artifact = build_quality_artifact(tmp_path, scan, verification, policy, "default")

    schema = Path(__file__).resolve().parents[1] / "schemas" / "plugin-quality.v1.json"
    Draft202012Validator(json.loads(schema.read_text(encoding="utf-8"))).validate(artifact)
    assert marker not in json.dumps(artifact)
    assert artifact["verify"]["workspace"] == "."
    assert [case["name"] for case in artifact["verify"]["cases"]] == ["stdio launch", "remote list", "server registry"]
    assert artifact["verify"]["cases"][0]["passed"] is True
    assert artifact["verify"]["traces"][0]["returncode"] == 0
    assert artifact["scan"]["universal"]["evidence"][1]["receipts"][0]["evidenceHash"] == "a" * 64
    assert marker in json.dumps(build_verification_payload(verification))

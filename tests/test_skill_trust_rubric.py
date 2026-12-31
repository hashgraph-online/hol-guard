"""The complete skill trust rubric is shared and selected results stay bound."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import trust_skill_rubric as rubric
from codex_plugin_scanner.checks.manifest_native import NativeManifestValidationError

ROOT = Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/testdata"


def _vectors():
    rows = [
        row
        for index in range(1, 5)
        for row in json.loads((ROOT / f"skill_trust_rubric_{index}.json").read_text(encoding="utf-8"))
    ]
    assert len(rows) == 240
    return rows


def test_complete_historical_skill_rubric_scores() -> None:
    table = rubric.skill_rubric()
    for row in _vectors():
        facts = cast(rubric.SkillFacts, row["facts"])
        assert rubric.compat_scores(table, facts) == row["scores"]


@pytest.mark.parametrize(
    "mode", ["prior", "honest", "pre-dispatch-timeout", "refusal", "wrong-hash", "wrong-score", "bool-score"]
)
def test_selected_skill_rubric_reply_is_bound_to_observations(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    table = rubric.skill_rubric()
    facts = cast(rubric.SkillFacts, _vectors()[7]["facts"])
    expected = rubric.compat_scores(table, facts)
    calls = 0

    def answer(_feature, _command, build, **options):
        nonlocal calls
        calls += 1
        assert options["bounded_input"]
        if mode == "prior":
            return None
        wire = build()
        assert json.loads(wire)["facts"] == facts
        if mode == "pre-dispatch-timeout":
            return None
        options["on_dispatch"]()
        if mode == "refusal":
            return None
        scores: list[object] = list(expected)
        response = {
            "schema": "guard.scanner-skill-trust-rubric-result.v1",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": scores,
        }
        if mode == "wrong-hash":
            response["request_sha256"] = "0" * 64
        elif mode == "wrong-score":
            scores[0] = 100
        elif mode == "bool-score":
            scores[7] = False
        return response

    monkeypatch.setattr(rubric, "runtime_answer", answer)
    if mode in {"prior", "honest"}:
        assert rubric.native_scores(table, facts) == expected
    else:
        with pytest.raises(NativeManifestValidationError):
            rubric.native_scores(table, facts)
    assert calls == 1


def test_materialized_historical_skill_domains_preserve_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import trust_skill_scoring as scoring
    from codex_plugin_scanner.checks.skill_security import SkillSecurityContext
    from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus, CiscoSkillScanSummary
    from codex_plugin_scanner.models import Finding, Severity

    monkeypatch.setattr(rubric, "runtime_answer", lambda *_a, **_kw: None)
    monkeypatch.setattr(scoring, "_skill_files", lambda *_a: (Path("SKILL.md"),))
    for row in _vectors():
        facts = cast(rubric.SkillFacts, row["facts"])
        desc = facts["description_length"]
        # Synthetic lengths reproduce the bounded historical observation; no source text is required.
        lengths = (int(desc), int(2 * desc) - int(desc))
        metadata = {
            "descriptions": tuple("x" * n for n in lengths),
            "homepage": "fixture" if facts["homepage"] else "",
            "repository": "fixture" if facts["repository"] else "",
            "commit": "fixture" if facts["commit"] else "",
            "tags": tuple(str(n) for n in range(facts["tags"])),
            "languages": ("english",) if facts["language"] else (),
        }
        manifest = {} if facts["upvotes"] == 107 else {"upvotes": facts["upvotes"]}
        frontmatter = {"name": "fixture", "description": "fixture"} if facts["manifest_valid"] else {"name": "fixture"}
        finding_severities = ("critical", "high", "medium", "low")
        findings = tuple(
            Finding("fixture", Severity(severity), "skill", "Synthetic finding", "Synthetic fixture")
            for severity, count in zip(finding_severities, facts["cisco_counts"], strict=True)
            for _ in range(count)
        )
        message = row["cisco_message"]
        summary = (
            CiscoSkillScanSummary(
                status=CiscoIntegrationStatus.ENABLED if facts["cisco_enabled"] else CiscoIntegrationStatus.SKIPPED,
                message=message,
                findings=findings,
                skills_scanned=1,
                skills_skipped=(),
                analyzers_used=(),
                policy_name="fixture",
                total_findings=len(findings),
                findings_by_severity={},
            )
            if message is not None
            else None
        )
        monkeypatch.setattr(scoring, "load_manifest", lambda *_a, value=manifest: value)
        monkeypatch.setattr(scoring, "parse_skill_frontmatter", lambda *_a, value=frontmatter: value)
        monkeypatch.setattr(scoring, "_normalized_skill_metadata", lambda *_a, value=metadata: value)
        domain = scoring.build_skill_domain(Path("."), SkillSecurityContext(summary))
        assert domain is not None
        adapters = domain.adapters
        assert [int(a.score) if a.emitted else None for a in adapters] == row["scores"]
        assert [a.applicable for a in adapters] == row["applicable"]
        assert [a.included_in_denominator for a in adapters] == row["included"]
        assert [a.components[0].rationale if a.components else None for a in adapters] == row["rationales"]


@pytest.mark.parametrize("filename", ["skill-rubric.v1.json", "skill-baseline.v1.json"])
def test_skill_rubric_rejects_tampered_packaged_data(filename: str, monkeypatch: pytest.MonkeyPatch) -> None:
    original = rubric.read_trust_asset

    def tampered(name: str) -> bytes:
        raw = original(name)
        return raw + b" " if name == filename else raw

    monkeypatch.setattr(rubric, "read_trust_asset", tampered)
    rubric.skill_rubric.cache_clear()
    try:
        with pytest.raises(ValueError, match="digest mismatch"):
            rubric.skill_rubric()
    finally:
        rubric.skill_rubric.cache_clear()


@pytest.mark.parametrize("upvotes", [True, False])
def test_boolean_upvotes_keep_the_historical_integer_score(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, upvotes: bool
) -> None:
    from codex_plugin_scanner import trust_skill_scoring as scoring
    from codex_plugin_scanner.checks.skill_security import SkillSecurityContext

    monkeypatch.setattr(scoring, "_skill_files", lambda *_a: (tmp_path / "SKILL.md",))
    monkeypatch.setattr(scoring, "parse_skill_frontmatter", lambda *_a: {"name": "fixture", "description": "fixture"})
    monkeypatch.setattr(scoring, "load_manifest", lambda *_a: {"upvotes": int(upvotes)})
    with monkeypatch.context() as prior:
        prior.setattr(rubric, "runtime_answer", lambda *_a, **_kw: None)
        expected = scoring.build_skill_domain(tmp_path, SkillSecurityContext(None))
    monkeypatch.setattr(scoring, "load_manifest", lambda *_a: {"upvotes": upvotes})

    def selected(_feature, _command, build, **kwargs):
        wire = build()
        facts = json.loads(wire)["facts"]
        assert type(facts["upvotes"]) is int and facts["upvotes"] == int(upvotes)
        kwargs["on_dispatch"]()
        return {
            "schema": rubric._RESULT_SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": rubric.compat_scores(rubric.skill_rubric(), facts),
        }

    monkeypatch.setattr(rubric, "runtime_answer", selected)
    assert expected is not None
    assert scoring.build_skill_domain(tmp_path, SkillSecurityContext(None)) == expected

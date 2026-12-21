"""A claim for a pair links its evidence (GSR-T099); the claim lists stay empty until one does."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ci.gauntlet import pair_claims

GOOD = {
    "floor_gate_run": "https://example.org/runs/1",
    "case_integrity_check": "https://example.org/runs/2",
    "narrowing_record": "https://example.org/records/3",
    "conformance_kit_run": "https://example.org/runs/5",
    "lane_results": {"case-a": "https://example.org/lanes/4"},
}


def _sources(tmp_path: Path, pairs: str = "") -> dict[str, Path]:
    sources = {}
    for name in pair_claims.LISTS:
        path = tmp_path / f"{name}.rs"
        body = pairs if name == "ENFORCED_PAIRS" else ""
        count = pairs.count("(") if name == "ENFORCED_PAIRS" else 0
        path.write_text(f"pub const {name}: [(&str, Platform); {count}] = [{body}];\n", encoding="utf-8")
        sources[name] = path
    return sources


def _claims(tmp_path: Path, claims: dict) -> Path:
    path = tmp_path / "claims.json"
    path.write_text(json.dumps({"schema": pair_claims.SCHEMA, "claims": claims}), encoding="utf-8")
    return path


def test_the_committed_claims_match_the_committed_lists() -> None:
    assert pair_claims.check() == []
    assert all(pairs == [] for pairs in pair_claims.listed_pairs().values())


def test_a_listed_pair_without_a_claim_is_refused(tmp_path: Path) -> None:
    sources = _sources(tmp_path, '("claude-code", Platform::Macos)')
    problems = pair_claims.check(_claims(tmp_path, {}), sources, {"case-a"})
    assert problems == ["claude-code/macos: no claim entry"]


def test_a_complete_claim_passes(tmp_path: Path) -> None:
    sources = _sources(tmp_path, '("claude-code", Platform::Macos)')
    assert pair_claims.check(_claims(tmp_path, {"claude-code/macos": GOOD}), sources, {"case-a"}) == []


def test_each_missing_link_is_named(tmp_path: Path) -> None:
    sources = _sources(tmp_path, '("codex", Platform::Linux)')
    claim = {**GOOD, "floor_gate_run": "see the run", "lane_results": {"case-b": "https://example.org/x"}}
    problems = pair_claims.check(_claims(tmp_path, {"codex/linux": claim}), sources, {"case-a"})
    assert any("floor_gate_run" in problem for problem in problems)
    assert any("case-b" in problem for problem in problems)


def test_a_claim_for_an_unlisted_pair_is_refused(tmp_path: Path) -> None:
    problems = pair_claims.check(_claims(tmp_path, {"codex/linux": GOOD}), _sources(tmp_path), {"case-a"})
    assert problems == ["codex/linux: a claim for a pair on no claim list"]


def test_a_claim_missing_a_required_lane_result_is_refused(tmp_path: Path) -> None:
    sources = _sources(tmp_path, '("claude-code", Platform::Macos)')
    claims = _claims(tmp_path, {"claude-code/macos": GOOD})
    problems = pair_claims.check(claims, sources, {"case-a", "case-b"}, {"case-a", "case-b"})
    assert problems == ["claude-code/macos: lane_results has no result for case-b"]


def test_the_committed_catalog_names_the_protection_cases_a_claim_must_cover() -> None:
    catalog = json.loads((pair_claims.ROOT / "ci/gauntlet/scenarios.json").read_text(encoding="utf-8"))
    required = {s["id"] for s in catalog["scenarios"] if s["expectation"] == "block" and not s.get("commands")}
    assert "secret-file-read" in required


def test_a_trailing_comma_in_a_pair_does_not_hide_it(tmp_path: Path) -> None:
    sources = _sources(tmp_path, '("claude-code", Platform::Linux,),')
    assert pair_claims.listed_pairs(sources)["ENFORCED_PAIRS"] == ["claude-code/linux"]


def test_content_that_is_not_a_pair_is_refused(tmp_path: Path) -> None:
    sources = _sources(tmp_path, 'pair_for("claude-code")')
    with pytest.raises(ValueError, match="cannot read as a pair"):
        pair_claims.listed_pairs(sources)

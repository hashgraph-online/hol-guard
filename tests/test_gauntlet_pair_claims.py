"""A claim for a pair links its evidence (GSR-T099); every listed pair has a complete one."""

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


def _sources(tmp_path: Path, pairs: str = "", default_on: str = "") -> dict[str, Path]:
    sources = {}
    for name in pair_claims.LISTS:
        path = tmp_path / f"{name}.rs"
        body = {"ENFORCED_PAIRS": pairs, "DEFAULT_ON_PAIRS": default_on}[name]
        count = body.count("(")
        path.write_text(f"pub const {name}: [(&str, Platform); {count}] = [{body}];\n", encoding="utf-8")
        sources[name] = path
    return sources


def _claims(tmp_path: Path, claims: dict) -> Path:
    path = tmp_path / "claims.json"
    path.write_text(json.dumps({"schema": pair_claims.SCHEMA, "claims": claims}), encoding="utf-8")
    return path


def test_the_committed_claims_match_the_committed_lists() -> None:
    assert pair_claims.check() == []
    assert pair_claims.listed_pairs() == {
        "DEFAULT_ON_PAIRS": [
            "claude-code/linux",
            "claude-code/macos",
            "claude-code/windows",
            "codex/macos",
            "oh-my-pi/macos",
            "omp/macos",
        ],
        "ENFORCED_PAIRS": [],
    }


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


def _problems(harness: str, not_driven: object, lanes: tuple[str, ...] = ("case-a",)) -> list[str]:
    """A claim owing ``case-a`` and ``case-b``; the lane leaves out ``case-b``; ``case-d`` is also known."""
    claim = {**GOOD, "lane_results": dict.fromkeys(lanes, "https://example.org/lanes/4"), "not_driven": not_driven}
    known = {"case-a", "case-b", "case-d"}
    return pair_claims.check_claim(f"{harness}/macos", claim, known, {"case-a", "case-b"}, {"case-b"})


def test_a_case_the_lane_leaves_out_is_answered_by_a_reason() -> None:
    assert _problems("codex", {"case-b": "this harness has no such tool"}) == []


def test_a_case_with_neither_a_result_nor_a_reason_is_refused() -> None:
    assert _problems("codex", {}) == ["codex/macos: lane_results has no result for case-b"]


def test_a_reason_for_a_case_the_lane_drives_is_refused() -> None:
    problems = _problems("codex", {"case-a": "not run", "case-b": "no such tool"}, lanes=("case-d",))
    assert problems == ["codex/macos: not_driven names case-a, which this harness's lane does not leave out"]


def test_a_reason_for_an_unknown_case_is_refused() -> None:
    problems = _problems("codex", {"case-b": "no such tool", "case-z": "no such tool"})
    assert problems == ["codex/macos: not_driven names case-z, which is not a catalog case"]


@pytest.mark.parametrize("reason", ["", "  ", None])
def test_an_empty_reason_is_refused(reason: object) -> None:
    assert _problems("codex", {"case-b": reason}) == ["codex/macos: not_driven gives no reason for case-b"]


def test_a_case_answered_both_ways_is_refused() -> None:
    problems = _problems("codex", {"case-b": "no such tool"}, lanes=("case-a", "case-b"))
    assert problems == ["codex/macos: case-b has both a lane result and a not_driven reason"]


@pytest.mark.parametrize("harness", ["omp", "oh-my-pi", "a-harness-nobody-wrote"])
def test_a_harness_without_a_lane_of_its_own_states_no_gap(tmp_path: Path, harness: str) -> None:
    sources = _sources(tmp_path, f'("{harness}", Platform::Macos)')
    claim = {**GOOD, "not_driven": {"case-b": "no such tool"}}
    problems = pair_claims.check(_claims(tmp_path, {f"{harness}/macos": claim}), sources, {"case-a", "case-b"})
    assert pair_claims.left_out_by_lane(harness) == set()
    assert problems == [f"{harness}/macos: not_driven names case-b, which this harness's lane does not leave out"]


@pytest.mark.parametrize("harness", ["claude-code", "codex"])
def test_the_lane_decides_which_cases_may_state_a_gap(harness: str) -> None:
    left_out = pair_claims.left_out_by_lane(harness)
    assert "omp-learn-memory-carries-a-standing-instruction" in left_out
    assert "secret-file-read" not in left_out


PAIR_SOURCE = '("claude-code", Platform::Macos)'
NO_KIT = {key: value for key, value in GOOD.items() if key != "conformance_kit_run"}


def _kit(tmp_path: Path, claim: dict, enforced: str = "", default_on: str = PAIR_SOURCE) -> list[str]:
    sources = _sources(tmp_path, enforced, default_on)
    return pair_claims.check(_claims(tmp_path, {"claude-code/macos": claim}), sources, {"case-a"})


def test_a_default_on_pair_may_say_why_the_kit_has_not_run(tmp_path: Path) -> None:
    assert _kit(tmp_path, {**NO_KIT, "kit_not_run": "no kit drives this harness"}) == []


@pytest.mark.parametrize("default_on", [PAIR_SOURCE, ""])
def test_an_enforced_pair_needs_the_kit_link(tmp_path: Path, default_on: str) -> None:
    claim = {**NO_KIT, "kit_not_run": "no kit drives this harness"}
    assert _kit(tmp_path, claim, PAIR_SOURCE, default_on) == [
        "claude-code/macos: kit_not_run is only for a default-on pair that is not enforced"
    ]


def test_a_kit_link_and_a_reason_together_are_refused(tmp_path: Path) -> None:
    assert _kit(tmp_path, {**GOOD, "kit_not_run": "no kit drives this harness"}) == [
        "claude-code/macos: give conformance_kit_run or kit_not_run, not both"
    ]


@pytest.mark.parametrize("reason", ["", "  ", None])
def test_an_empty_kit_reason_is_refused(tmp_path: Path, reason: object) -> None:
    assert _kit(tmp_path, {**NO_KIT, "kit_not_run": reason}) == ["claude-code/macos: kit_not_run gives no reason"]


def test_neither_a_kit_link_nor_a_reason_is_refused(tmp_path: Path) -> None:
    assert _kit(tmp_path, NO_KIT) == ["claude-code/macos: conformance_kit_run must be an https link"]

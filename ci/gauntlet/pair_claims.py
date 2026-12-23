"""The evidence every claim for a harness and platform pair must link (GSR-T099).

A pair on any of the claim lists (`DEFAULT_ON_PAIRS`, `ENFORCED_PAIRS`) needs an entry in
`docs/guard/pair-claims.json` that links its floor-gate run, its case-integrity check, the
narrowing record as it stood, the conformance kit run (GSR-T087) and the lane results for each
protection case the scripted driver cannot run (a catalog case that expects a block and has no
commands).
The lists are empty today, so no claim exists and the check only proves the rule.

    python -m ci.gauntlet.pair_claims
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CLAIMS = ROOT / "docs/guard/pair-claims.json"
SCHEMA = "hol.guard.pair-claims.v1"
LISTS = {
    "DEFAULT_ON_PAIRS": ROOT / "rust/crates/guard-command/src/contained_entry.rs",
    "ENFORCED_PAIRS": ROOT / "rust/crates/guard-command/src/enforcement_mode.rs",
}
LINKS = ("floor_gate_run", "case_integrity_check", "narrowing_record", "conformance_kit_run")
PAIR = re.compile(r'\(\s*"([a-z0-9-]+)"\s*,\s*(?:[A-Za-z_:]*::)?(Macos|Linux|Windows)\s*,?\s*\)')
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def listed_pairs(sources: dict[str, Path] = LISTS) -> dict[str, list[str]]:
    """The pairs each Rust list names, as ``harness/platform``."""
    found: dict[str, list[str]] = {}
    for name, path in sources.items():
        text = path.read_text(encoding="utf-8")
        match = re.search(rf"const {name}\s*:[^=]*=\s*\[(.*?)\];", text, re.S)
        if match is None:
            raise ValueError(f"{path.name}: {name} not found")
        body = COMMENT.sub("", match.group(1))
        leftover = PAIR.sub("", body).replace(",", "").strip()
        if leftover:
            raise ValueError(f"{path.name}: {name} holds content this check cannot read as a pair")
        found[name] = [f"{harness}/{platform.lower()}" for harness, platform in PAIR.findall(body)]
    return found


def _link(value: object) -> bool:
    return isinstance(value, str) and value.startswith("https://") and " " not in value


def check_claim(pair: str, claim: Any, known_cases: set[str], required_cases: set[str] | None = None) -> list[str]:
    if not isinstance(claim, dict):
        return [f"{pair}: no claim entry"]
    problems = [f"{pair}: {field} must be an https link" for field in LINKS if not _link(claim.get(field))]
    lanes = claim.get("lane_results")
    if not isinstance(lanes, dict) or not lanes:
        problems.append(f"{pair}: lane_results must link a lane result for each case the scripted driver cannot run")
        return problems
    problems.extend(
        f"{pair}: lane_results has no result for {case}" for case in sorted((required_cases or set()) - set(lanes))
    )
    for case, link in lanes.items():
        if case not in known_cases:
            problems.append(f"{pair}: lane result names {case}, which is not a catalog case")
        if not _link(link):
            problems.append(f"{pair}: lane result for {case} must be an https link")
    return problems


def check(
    claims_path: Path = CLAIMS,
    sources: dict[str, Path] = LISTS,
    known_cases: set[str] | None = None,
    required_cases: set[str] | None = None,
) -> list[str]:
    document = json.loads(claims_path.read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        return [f"{claims_path.name}: schema must be {SCHEMA}"]
    claims = document.get("claims")
    if not isinstance(claims, dict):
        return [f"{claims_path.name}: claims must be an object keyed by harness/platform"]
    if known_cases is None:
        catalog = json.loads((ROOT / "ci/gauntlet/scenarios.json").read_text(encoding="utf-8"))
        known_cases = {entry["id"] for entry in catalog["scenarios"]}
        if required_cases is None:
            required_cases = {
                entry["id"]
                for entry in catalog["scenarios"]
                if entry.get("expectation") == "block" and not entry.get("commands")
            }
    problems: list[str] = []
    listed = {pair for pairs in listed_pairs(sources).values() for pair in pairs}
    for pair in sorted(listed):
        problems.extend(check_claim(pair, claims.get(pair), known_cases, required_cases))
    problems.extend(f"{pair}: a claim for a pair on no claim list" for pair in sorted(set(claims) - listed))
    return problems


def main() -> int:
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

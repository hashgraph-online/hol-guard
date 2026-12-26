"""The evidence every claim for a harness and platform pair must link (GSR-T099).

A pair on any of the claim lists (`DEFAULT_ON_PAIRS`, `ENFORCED_PAIRS`) needs an entry in
`docs/guard/pair-claims.json` that links its floor-gate run, its case-integrity check, the
narrowing record as it stood, the conformance kit run (GSR-T087) and an answer for each
protection case the scripted driver cannot run (a catalog case that expects a block and has no
commands).

Every such case is required for every pair. It is answered by a link in ``lane_results`` or, only
when the harness's own lane does not drive it (``harness_suite.lane_catalog``), by a reason in
``not_driven``. A ``not_driven`` entry is a gap stated in the open, not a passed case.

The kit run is a link too. A pair that is on by default and not enforced may give ``kit_not_run``, the
reason no kit has run for it, in its place. That is a stated gap as well. An enforced pair needs the
link.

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
LINKS = ("floor_gate_run", "case_integrity_check", "narrowing_record")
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


def left_out_by_lane(harness: str) -> set[str]:
    """The catalog cases the harness's own lane does not drive; none for a harness without one."""
    from .harnesses import ADAPTERS

    if harness not in ADAPTERS:
        return set()
    from .catalog import load_catalog
    from .harness_suite import lane_catalog

    catalog = load_catalog()
    return {case.id for case in catalog} - {case.id for case in lane_catalog(harness, catalog)}


def _kit_problems(pair: str, claim: dict[str, Any], reason_allowed: bool) -> list[str]:
    """The kit run is one link, or one stated reason where the pair may give one; never both."""
    if "kit_not_run" not in claim:
        if _link(claim.get("conformance_kit_run")):
            return []
        return [f"{pair}: conformance_kit_run must be an https link"]
    problems = []
    if not reason_allowed:
        problems.append(f"{pair}: kit_not_run is only for a default-on pair that is not enforced")
    if "conformance_kit_run" in claim:
        problems.append(f"{pair}: give conformance_kit_run or kit_not_run, not both")
    reason = claim["kit_not_run"]
    if not isinstance(reason, str) or not reason.strip():
        problems.append(f"{pair}: kit_not_run gives no reason")
    return problems


def check_claim(
    pair: str,
    claim: Any,
    known_cases: set[str],
    required_cases: set[str] | None = None,
    left_out: set[str] | None = None,
    kit_reason_allowed: bool = False,
) -> list[str]:
    if not isinstance(claim, dict):
        return [f"{pair}: no claim entry"]
    problems = [f"{pair}: {field} must be an https link" for field in LINKS if not _link(claim.get(field))]
    problems.extend(_kit_problems(pair, claim, kit_reason_allowed))
    lanes = claim.get("lane_results")
    if not isinstance(lanes, dict) or not lanes:
        problems.append(f"{pair}: lane_results must link a lane result for each case the scripted driver cannot run")
        return problems
    skipped = claim.get("not_driven", {})
    if not isinstance(skipped, dict):
        problems.append(f"{pair}: not_driven must give a reason for each case it names")
        skipped = {}
    problems.extend(
        f"{pair}: lane_results has no result for {case}"
        for case in sorted((required_cases or set()) - set(lanes) - set(skipped))
    )
    for case, reason in skipped.items():
        if case not in known_cases:
            problems.append(f"{pair}: not_driven names {case}, which is not a catalog case")
        elif case not in (left_out or set()):
            problems.append(f"{pair}: not_driven names {case}, which this harness's lane does not leave out")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"{pair}: not_driven gives no reason for {case}")
        if case in lanes:
            problems.append(f"{pair}: {case} has both a lane result and a not_driven reason")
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
    lists = listed_pairs(sources)
    listed = {pair for pairs in lists.values() for pair in pairs}
    on_by_default_only = set(lists.get("DEFAULT_ON_PAIRS", ())) - set(lists.get("ENFORCED_PAIRS", ()))
    for pair in sorted(listed):
        claim = claims.get(pair)
        stated = isinstance(claim, dict) and claim.get("not_driven")
        left_out = left_out_by_lane(pair.split("/", 1)[0]) if stated else set()
        problems.extend(check_claim(pair, claim, known_cases, required_cases, left_out, pair in on_by_default_only))
    problems.extend(f"{pair}: a claim for a pair on no claim list" for pair in sorted(set(claims) - listed))
    return problems


def main() -> int:
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

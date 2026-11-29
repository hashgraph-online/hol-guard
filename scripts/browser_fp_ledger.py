#!/usr/bin/env python3
"""Check the browser false-positive ledger and render it for the tracking issue (BP-T188).

Every browser false-positive class found by mining (``scripts/mine_browser_prompts.py``) or in a
Gauntlet lane gets one row in ``docs/guard/browser-false-positive-ledger.json``: the class, its
reason code, the driver, the fix pull request, the benign gate row id and the live Gauntlet case
id. A class without all three ids is open. A class the review keeps on purpose records why in
``by_design`` instead of a fix.

``--check`` fails when a row is malformed or names a gate row, live case or driver that does not
exist, so the ledger cannot claim coverage the repository lacks. Without it the script prints the
Markdown table that goes into the tracking issue. Run it after the mining tool, before each release
and after each new reference driver.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPOSITORY = Path(__file__).resolve().parents[1]
LEDGER = "docs/guard/browser-false-positive-ledger.json"
SCHEMA = "hol.guard.browser-false-positive-ledger.v1"
GATE = "tests/fixtures/benign_false_positive_gate.json"
LIVE_CATALOGS = (
    "ci/gauntlet/browser.json",
    "ci/gauntlet/scenarios.json",
    "ci/gauntlet/approval_retry.json",
    "ci/gauntlet/full_tasks.json",
)
DRIVERS = "contributions/browser-drivers"
# A class seen on a driver no first-party profile matches.
UNMATCHED_DRIVER = "unmatched"
FIELDS = frozenset({"class", "reason_code", "driver", "fix_pr", "gate_row", "live_case", "by_design"})
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,95}$")


class LedgerError(Exception):
    """The ledger is malformed or names something the repository lacks."""


@dataclass(frozen=True)
class Known:
    gate_rows: frozenset[str]
    live_cases: frozenset[str]
    drivers: frozenset[str]


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise LedgerError(f"{path.name} could not be read") from error


def known(repository: Path) -> Known:
    gate = _load(repository / GATE)
    rows = {case["id"] for key in ("cases", "mcp_cases") for case in gate.get(key, [])}
    cases = {scenario["id"] for name in LIVE_CATALOGS for scenario in _load(repository / name)["scenarios"]}
    drivers = {_load(path)["id"] for path in sorted((repository / DRIVERS).glob("*.json"))}
    return Known(frozenset(rows), frozenset(cases), frozenset({*drivers, UNMATCHED_DRIVER}))


def status(row: dict[str, Any]) -> str:
    if row.get("by_design"):
        return "by design"
    return "closed" if all(row.get(key) for key in ("fix_pr", "gate_row", "live_case")) else "open"


def problems(ledger: Any, facts: Known) -> list[str]:
    """Every reason the ledger cannot be trusted, empty when it checks out."""
    if not isinstance(ledger, dict) or ledger.get("schema") != SCHEMA or not isinstance(ledger.get("classes"), list):
        return [f"the ledger must be an object with schema {SCHEMA} and a classes array"]
    found: list[str] = []
    seen: set[str] = set()
    for index, row in enumerate(ledger["classes"]):
        where = f"class {index + 1}"
        if not isinstance(row, dict):
            found.append(f"{where} is not an object")
            continue
        name = row.get("class")
        where = f"class {name!r}" if isinstance(name, str) else where
        if unknown := sorted(set(row) - FIELDS):
            found.append(f"{where} has unknown fields: {', '.join(unknown)}")
        for key in ("class", "reason_code"):
            if not isinstance(row.get(key), str) or not _SLUG.fullmatch(row[key]):
                found.append(f"{where} needs a lowercase {key}")
        if isinstance(name, str):
            if name in seen:
                found.append(f"{where} is listed twice")
            seen.add(name)
        # Ids are compared against sets, so a hand-edited list or object is reported, never raised.
        driver = row.get("driver")
        if not isinstance(driver, str) or driver not in facts.drivers:
            found.append(f"{where} names a driver with no first-party profile; use {UNMATCHED_DRIVER!r}")
        pr = row.get("fix_pr")
        if pr is not None and (not isinstance(pr, int) or isinstance(pr, bool) or pr <= 0):
            found.append(f"{where} needs fix_pr as a pull request number")
        if (gate := row.get("gate_row")) is not None and (not isinstance(gate, str) or gate not in facts.gate_rows):
            found.append(f"{where} names gate row {gate!r}, which is not in the benign gate")
        if (case := row.get("live_case")) is not None and (not isinstance(case, str) or case not in facts.live_cases):
            found.append(f"{where} names live case {case!r}, which is in no Gauntlet catalog")
        design = row.get("by_design")
        if design is not None and (not isinstance(design, str) or not design.strip()):
            found.append(f"{where} needs by_design as a sentence saying why the review stays")
        if design and pr is not None:
            found.append(f"{where} cannot be both fixed and kept by design")
    return found


def _cell(value: Any, prefix: str = "") -> str:
    return f"{prefix}{value}" if value not in (None, "") else "missing"


def table(ledger: dict[str, Any]) -> str:
    rows = sorted(ledger["classes"], key=lambda row: ({"open": 0, "closed": 2}.get(status(row), 1), row["class"]))
    counts = {state: sum(status(row) == state for row in rows) for state in ("open", "closed", "by design")}
    lines = [
        "## Browser false-positive ledger",
        "",
        f"{counts['open']} open, {counts['closed']} closed, {counts['by design']} by design. "
        "A class is closed once it has a fix pull request, a benign gate row and a live Gauntlet case.",
        "",
    ]
    if not rows:
        return "\n".join([*lines, "No browser false-positive class has been recorded.", ""])
    lines += [
        "| Class | Reason code | Driver | Fix pull request | Gate row | Live case | Status |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        fix = (
            # Whitespace collapses so a line break in the reason cannot split the table row.
            "by design: " + " ".join(row["by_design"].split()).replace("|", "/")
            if row.get("by_design")
            else _cell(row.get("fix_pr"), "#")
        )
        lines.append(
            f"| `{row['class']}` | `{row['reason_code']}` | `{row['driver']}` | {fix} "
            f"| {_cell(row.get('gate_row'))} | {_cell(row.get('live_case'))} | {status(row)} |"
        )
    return "\n".join([*lines, ""])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repository", type=Path, default=REPOSITORY)
    parser.add_argument("--check", action="store_true", help="fail when the ledger names something missing")
    args = parser.parse_args(argv)
    try:
        ledger = _load(args.repository / LEDGER)
        found = problems(ledger, known(args.repository))
    except LedgerError as error:
        print(error, file=sys.stderr)
        return 1
    if found:
        print("\n".join(found), file=sys.stderr)
        return 1
    if not args.check:
        print(table(ledger), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())

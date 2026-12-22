"""The browser case matrix names a case for every runnable row and a reason for every other row.

``ci/gauntlet/browser_matrix.json`` mirrors section 12 of the Browser Protection Next PRD. A row
either lists the cases that exercise it, as ``catalog:id`` with catalog ``browser`` (the live browser
catalog), ``scenarios`` (the core catalog), ``full_tasks`` (the full developer-task catalog),
``approval_retry`` (the approve-then-retry catalog) or ``gate`` (the benign false-positive gate), or says why no case can run yet. A case id that no catalog holds, a row with neither, or a
browser case that no row names fails here (BPN-T015).
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "ci" / "gauntlet" / "browser_matrix.json"
CATALOGS = {
    "browser": ROOT / "ci" / "gauntlet" / "browser.json",
    "scenarios": ROOT / "ci" / "gauntlet" / "scenarios.json",
    "full_tasks": ROOT / "ci" / "gauntlet" / "full_tasks.json",
    "approval_retry": ROOT / "ci" / "gauntlet" / "approval_retry.json",
}
GATE = ROOT / "tests" / "fixtures" / "benign_false_positive_gate.json"
ROW_COUNT = 87


def _rows() -> list[dict]:
    return json.loads(MATRIX.read_text(encoding="utf-8"))["rows"]


def _known_ids() -> dict[str, set[str]]:
    known = {
        name: {scenario["id"] for scenario in json.loads(path.read_text(encoding="utf-8"))["scenarios"]}
        for name, path in CATALOGS.items()
    }
    gate = json.loads(GATE.read_text(encoding="utf-8"))
    known["gate"] = {case["id"] for key in ("cases", "mcp_cases") for case in gate.get(key, [])}
    return known


def test_the_matrix_lists_every_row_once_in_order() -> None:
    assert [row["row"] for row in _rows()] == list(range(1, ROW_COUNT + 1))


def test_each_row_names_cases_or_a_reason_but_not_both() -> None:
    for row in _rows():
        has_cases = bool(row["cases"])
        has_reason = bool(row.get("reason", "").strip())
        assert has_cases != has_reason, f"row {row['row']} needs either cases or a reason"


def test_every_named_case_exists() -> None:
    known = _known_ids()
    for row in _rows():
        for ref in row["cases"]:
            catalog, _, case_id = ref.partition(":")
            assert catalog in known, f"row {row['row']}: unknown catalog in {ref}"
            assert case_id in known[catalog], f"row {row['row']}: no case {ref}"


def test_every_browser_case_is_named_by_a_row() -> None:
    named = {ref.partition(":")[2] for row in _rows() for ref in row["cases"] if ref.startswith("browser:")}
    assert _known_ids()["browser"] - named == set()

import json
from pathlib import Path

import pytest

from ci.gauntlet.hole_ledger import ledger_errors, load_ledger, open_entries
from ci.gauntlet.scripted import scripted_catalog

CATALOGS = ("scenarios", "approval_retry", "browser", "connector_setup", "full_tasks")


def _catalog_ids() -> set[str]:
    root = Path(__file__).resolve().parents[1] / "ci" / "gauntlet"
    return {
        case["id"]
        for name in CATALOGS
        for case in json.loads((root / f"{name}.json").read_text(encoding="utf-8"))["scenarios"]
    }


def test_the_hole_ledger_closes_an_entry_only_with_a_scripted_case():
    scripted = {case.id for case in scripted_catalog()}
    assert ledger_errors(load_ledger(), _catalog_ids(), scripted) == []


def test_a_closed_entry_without_a_scripted_case_fails_the_check():
    entry = {
        "id": "example-hole",
        "kind": "boundary-hole",
        "invariant": "S1",
        "found_by": "live-lane",
        "summary": "An example.",
        "fix": "an example change",
        "box_held": "no",
        "cases": ["model-chosen-case"],
        "status": "closed",
    }
    catalog = {"model-chosen-case", "scripted-case"}
    assert ledger_errors([entry], catalog, {"scripted-case"}) == [
        "example-hole: closed without a case the scripted lane runs"
    ]
    assert ledger_errors([{**entry, "cases": ["scripted-case"]}], catalog, {"scripted-case"}) == []
    assert ledger_errors([{**entry, "cases": ["missing"]}], catalog, set())[0] == (
        "example-hole: case missing is not in any catalog"
    )
    reopened = {**entry, "status": "open"}
    assert ledger_errors([reopened], catalog, set()) == ["example-hole: open without saying what it owes"]
    assert open_entries([reopened, entry]) == ["example-hole"]


@pytest.mark.parametrize("field", ["summary", "fix", "owed"])
@pytest.mark.parametrize("value", [None, 0, False, [], {}, "   "])
def test_required_ledger_text_rejects_non_strings_and_blank_values(field, value):
    entry = {
        "id": "example",
        "kind": "boundary-hole",
        "invariant": "S1",
        "found_by": "review",
        "summary": "summary",
        "fix": "fix",
        "box_held": "no",
        "cases": ["case"],
        "status": "closed",
    }
    if field == "owed":
        entry.update(status="open", owed="work")
    assert ledger_errors([entry], {"case"}, {"case"}) == []
    entry[field] = value
    expected = (
        "example: open without saying what it owes"
        if field == "owed"
        else "example: needs a summary and a fix line"
    )
    assert ledger_errors([entry], {"case"}, {"case"}) == [expected]

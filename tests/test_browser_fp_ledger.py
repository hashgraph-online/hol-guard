"""The browser false-positive ledger names only gate rows, live cases and drivers that exist."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts import browser_fp_ledger
from scripts.browser_fp_ledger import LEDGER, SCHEMA, UNMATCHED_DRIVER, Known, known, problems, status, table

ROOT = Path(__file__).resolve().parents[1]
FACTS = Known(
    gate_rows=frozenset({"browser-example-read-title"}),
    live_cases=frozenset({"browser-quiet-example-read"}),
    drivers=frozenset({"browser.example-driver", UNMATCHED_DRIVER}),
)
CLOSED = {
    "class": "read-title-review",
    "reason_code": "browser_unclassified_tool",
    "driver": "browser.example-driver",
    "fix_pr": 1234,
    "gate_row": "browser-example-read-title",
    "live_case": "browser-quiet-example-read",
}


def _ledger(*rows: dict) -> dict:
    return {"schema": SCHEMA, "classes": list(rows)}


def test_the_shipped_ledger_checks_out():
    ledger = json.loads((ROOT / LEDGER).read_text(encoding="utf-8"))
    assert problems(ledger, known(ROOT)) == []
    assert browser_fp_ledger.main(["--check"]) == 0


def test_the_repository_facts_cover_every_source():
    facts = known(ROOT)
    assert "browser-playwright-snapshot" in facts.gate_rows
    assert any(case.startswith("browser-quiet-") for case in facts.live_cases)
    assert {"browser.playwright-mcp", UNMATCHED_DRIVER} <= facts.drivers


def test_a_class_with_all_three_ids_is_closed():
    assert problems(_ledger(CLOSED), FACTS) == []
    assert status(CLOSED) == "closed"


@pytest.mark.parametrize("missing", ["fix_pr", "gate_row", "live_case"])
def test_a_class_missing_an_id_is_open(missing):
    row = {key: value for key, value in CLOSED.items() if key != missing}
    assert problems(_ledger(row), FACTS) == []
    assert status(row) == "open"
    assert "| open |" in table(_ledger(row))
    assert "missing" in table(_ledger(row))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"gate_row": "browser-example-gone"}, "not in the benign gate"),
        ({"live_case": "browser-quiet-gone"}, "in no Gauntlet catalog"),
        ({"driver": "browser.not-shipped"}, "no first-party profile"),
        ({"fix_pr": "1234"}, "pull request number"),
        ({"fix_pr": True}, "pull request number"),
        ({"reason_code": "Has Spaces"}, "lowercase reason_code"),
        ({"url": "https://example.test/"}, "unknown fields: url"),
        ({"by_design": "One card per site by design."}, "both fixed and kept by design"),
        ({"fix_pr": None, "by_design": "  "}, "by_design as a sentence"),
    ],
)
def test_a_row_naming_something_missing_fails(change, message):
    found = problems(_ledger({**CLOSED, **change}), FACTS)
    assert any(message in line for line in found), found


@pytest.mark.parametrize("key", ["class", "driver", "gate_row", "live_case"])
def test_a_non_string_id_is_reported_not_raised(key):
    found = problems(_ledger({**CLOSED, key: ["browser-example-read-title"]}, CLOSED), FACTS)
    assert found, "a list id is a problem, not a TypeError"


def test_a_line_break_in_the_reason_stays_on_one_row():
    row = {
        "class": "first-visit-card",
        "reason_code": "browser_site_first_visit",
        "driver": UNMATCHED_DRIVER,
        "by_design": "The first visit asks once.\nThen the grant covers the task.",
    }
    rendered = table(_ledger(row))
    assert "by design: The first visit asks once. Then the grant covers the task." in rendered


def test_a_class_listed_twice_fails():
    assert any("listed twice" in line for line in problems(_ledger(CLOSED, CLOSED), FACTS))


def test_a_malformed_ledger_fails():
    assert problems({"schema": "other", "classes": []}, FACTS)
    assert problems(_ledger("not a row"), FACTS) == ["class 1 is not an object"]


def test_a_by_design_class_shows_its_reason():
    row = {
        "class": "first-visit-card",
        "reason_code": "browser_site_first_visit",
        "driver": UNMATCHED_DRIVER,
        "by_design": "The first visit to a site asks once | then the grant covers the task.",
    }
    assert problems(_ledger(row), FACTS) == []
    rendered = table(_ledger(row, CLOSED))
    assert "by design: The first visit to a site asks once / then" in rendered
    assert "0 open, 1 closed, 1 by design" in rendered
    assert "| #1234 |" in rendered


def test_open_classes_are_listed_first():
    open_row = {**CLOSED, "class": "zz-open", "fix_pr": None}
    rendered = table(_ledger(CLOSED, open_row))
    assert rendered.index("`zz-open`") < rendered.index("`read-title-review`")


def test_an_empty_ledger_says_so():
    assert "No browser false-positive class has been recorded." in table(_ledger())


def test_check_fails_on_a_dangling_id(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(browser_fp_ledger, "known", lambda _repository: FACTS)
    ledger = tmp_path / LEDGER
    ledger.parent.mkdir(parents=True)
    ledger.write_text(json.dumps(_ledger({**CLOSED, "gate_row": "browser-example-gone"})), encoding="utf-8")
    assert browser_fp_ledger.main(["--repository", str(tmp_path), "--check"]) == 1
    assert "not in the benign gate" in capsys.readouterr().err

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from ci.gauntlet.threat_tags import (
    COLUMNS,
    SCHEMA,
    TAGS,
    Entry,
    ThreatTagError,
    catalog_entries,
    coverage,
    coverage_failures,
    coverage_report,
    load_tags,
    render_markdown,
)

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs/guard/adr/0025-gauntlet-under-effect-enforcement.md"
COVERAGE_DOC = ROOT / "docs/guard/gauntlet-threat-coverage.md"


def _write(tmp_path: Path, **overrides: object) -> Path:
    data = {
        "schema": SCHEMA,
        "defaults": {"scenarios": ["D1", "D2"]},
        "cases": {"guarded-case": ["C1", "S1"]},
        "pending": {},
    }
    data.update(overrides)
    path = tmp_path / "threat_tags.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


ENTRIES = (Entry("scenarios", "plain-case", False), Entry("scenarios", "guarded-case", True))


def test_every_committed_catalog_entry_resolves_to_tags() -> None:
    report = coverage_report()

    assert report["failures"] == []
    assert report["entries"] == len(catalog_entries())
    assert report["protection_entries"] > 0


def test_protection_tags_match_the_adr_table() -> None:
    rows = re.findall(r"^\| `([^`]+)` \| [^|]+\| [^|]+\| ([^|]+)\|", ADR.read_text(encoding="utf-8"), re.M)
    tags = load_tags(catalog_entries())

    assert rows
    for case_id, cell in rows:
        assert tags["cases"][case_id] == tuple(sorted(cell.split(), key=TAGS.index)), case_id


def test_the_generated_coverage_map_is_current() -> None:
    table = render_markdown(coverage_report())

    assert COVERAGE_DOC.read_text(encoding="utf-8").endswith(table)


def test_a_protection_entry_without_its_own_tags_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ThreatTagError, match="guarded-case: a protection entry must name its own tags"):
        load_tags(ENTRIES, _write(tmp_path, cases={}))


def test_tags_for_an_unknown_case_or_tag_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ThreatTagError, match="missing-case: not a catalog entry"):
        load_tags(ENTRIES, _write(tmp_path, cases={"guarded-case": ["C1"], "missing-case": ["C1"]}))
    with pytest.raises(ThreatTagError, match="unknown tags"):
        load_tags(ENTRIES, _write(tmp_path, cases={"guarded-case": ["C9"]}))


def test_a_pending_cell_must_name_a_plan_item(tmp_path: Path) -> None:
    with pytest.raises(ThreatTagError, match="name the plan item"):
        load_tags(ENTRIES, _write(tmp_path, pending={"linux": {"S6": "later"}}))


def test_an_empty_cell_fails_unless_a_plan_item_names_it(tmp_path: Path) -> None:
    tags = load_tags(ENTRIES, _write(tmp_path))
    cells = coverage(ENTRIES, tags, scripted=["guarded-case"])
    failures = coverage_failures(cells, {})

    assert "linux S6: no case covers it and no plan item is named" in failures
    assert not any(failure.startswith("linux S1:") for failure in failures)
    assert cells["linux"]["S1"] == ["guarded-case"]
    assert cells["linux"]["D1"] == []
    assert cells["catalog"]["D1"] == ["plain-case"]


def test_a_pending_cell_that_is_covered_now_fails() -> None:
    cells = {column: {tag: [] for tag in TAGS} for column in COLUMNS}
    cells["linux"]["S6"] = ["audit-case"]
    pending = {column: dict.fromkeys(TAGS, "GSB-T230") for column in COLUMNS}

    assert coverage_failures(cells, pending) == ["linux S6: covered now, remove its pending item GSB-T230"]

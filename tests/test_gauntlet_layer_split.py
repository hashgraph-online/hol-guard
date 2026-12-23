from __future__ import annotations

from ci.gauntlet import layer_split
from ci.gauntlet.case_baseline import CORE, catalog_rows, expectation, is_original_protection
from ci.gauntlet.catalog import load_catalog


def test_every_protection_case_is_in_exactly_one_layer() -> None:
    layers = layer_split.split()
    placed = [case for kinds in layers.values() for ids in kinds.values() for case in ids]
    blocking = [scenario.id for scenario in load_catalog() if scenario.expectation == "block"]
    for name, rows in catalog_rows().items():
        if name != CORE:
            blocking.extend(row["id"] for row in rows if expectation(row) == "block")
    assert sorted(placed) == sorted(blocking)
    assert len(placed) == len(set(placed))


def test_original_and_added_are_split_by_the_baseline() -> None:
    for kinds in layer_split.split().values():
        assert all(is_original_protection(case) for case in kinds["original"])
        assert not any(is_original_protection(case) for case in kinds["added"])


def test_second_wall_originals_exclude_the_unchanged_layer() -> None:
    layers = layer_split.split()
    originals = layer_split.second_wall_originals(layers)
    assert originals
    assert not set(originals) & set(layers["unchanged"]["original"])


def test_the_report_names_the_second_wall_cases_on_request() -> None:
    layers = layer_split.split()
    plain = "\n".join(layer_split.render(layers))
    named = "\n".join(layer_split.render(layers, ids=True))
    case = layer_split.second_wall_originals(layers)[0]
    assert case not in plain
    assert case in named

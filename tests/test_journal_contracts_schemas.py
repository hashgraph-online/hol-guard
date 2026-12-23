"""The undo journal's rebuildable catalog (ADR 0027) matches its schema.

The Rust crate guard-undo-journal embeds the same data file and refuses a catalog whose names are
not plain directory names (rust/crates/guard-undo-journal/src/catalog_tests.rs).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contracts" / "journal" / "rebuildable-paths.v1.schema.json").read_text(encoding="utf-8"))
DATA = json.loads(
    (ROOT / "rust" / "crates" / "guard-undo-journal" / "data" / "rebuildable-paths.v1.json").read_text(encoding="utf-8")
)


def _errors(value: Any) -> list[str]:
    return [error.message for error in Draft202012Validator(SCHEMA).iter_errors(value)]


def test_schema_is_valid_draft_2020_12() -> None:
    Draft202012Validator.check_schema(SCHEMA)


def test_shipped_catalog_validates() -> None:
    assert _errors(DATA) == []


def test_directory_names_are_unique_per_condition() -> None:
    keys = [json.dumps(rule, sort_keys=True) for rule in DATA["directories"]]
    assert len(keys) == len(set(keys))


def test_a_path_for_a_directory_name_is_refused() -> None:
    for name in ("../up", "a/b", ".", ".."):
        broken = copy.deepcopy(DATA)
        broken["directories"][0]["name"] = name
        assert _errors(broken), name


def test_an_unknown_field_is_refused() -> None:
    broken = copy.deepcopy(DATA)
    broken["directories"][0]["glob"] = "**"
    assert _errors(broken)

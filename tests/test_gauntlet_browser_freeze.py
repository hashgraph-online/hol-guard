"""The browser cases and gate rows that stood before silent browser protection stay as written."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import browser_freeze as freeze
from ci.gauntlet.case_baseline import CATALOGS

BROWSER_CATALOG = "ci/gauntlet/browser.json"


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    for name in (*(f"ci/gauntlet/{catalog}" for catalog in CATALOGS), freeze.GATE):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(freeze.ROOT / name, target)
    return tmp_path


def _change(root: Path, name: str, change: Callable[[dict[str, Any]], None]) -> list[str]:
    path = root / name
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    return freeze.check(freeze.load(), root)


def _block_row(document: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in document["mcp_cases"] if row["expect"] == "block")


def test_every_frozen_browser_row_stands_as_written() -> None:
    assert freeze.check(freeze.load()) == []


def test_the_list_covers_the_browser_catalog_and_the_gate() -> None:
    held = freeze.load()["sections"]
    assert len(held[f"{BROWSER_CATALOG}#scenarios"]) >= 40
    assert len(held[f"{freeze.GATE}#mcp_cases"]) >= 500


def test_an_untouched_copy_passes(copy: Path) -> None:
    assert freeze.check(freeze.load(), copy) == []


def test_a_flipped_gate_row_fails(copy: Path) -> None:
    errors = _change(copy, freeze.GATE, lambda document: _block_row(document).update(expect="allow"))
    assert len(errors) == 1
    assert "changed" in errors[0]


def test_a_relabelled_state_fails(copy: Path) -> None:
    errors = _change(copy, freeze.GATE, lambda document: _block_row(document).update(state="clean-session"))
    assert len(errors) == 1


def test_a_removed_case_fails(copy: Path) -> None:
    errors = _change(copy, BROWSER_CATALOG, lambda document: document["scenarios"].pop(0))
    assert len(errors) == 1
    assert "removed or moved" in errors[0]


def test_a_newly_excused_row_fails(copy: Path) -> None:
    def excuse(document: dict[str, Any]) -> None:
        document["pending_fix"][_block_row(document)["id"]] = "later"

    errors = _change(copy, freeze.GATE, excuse)
    assert len(errors) == 1
    assert "newly excused" in errors[0]


def test_a_new_row_next_to_the_old_ones_is_accepted(copy: Path) -> None:
    def add(document: dict[str, Any]) -> None:
        document["mcp_cases"].append(
            {**_block_row(document), "id": "browser-new-named-state", "state": "clean-session"}
        )

    assert _change(copy, freeze.GATE, add) == []


def test_write_does_not_replace_the_list(capsys: pytest.CaptureFixture[str]) -> None:
    before = freeze.FREEZE.read_bytes()
    assert freeze.main(["write"]) == 2
    assert freeze.FREEZE.read_bytes() == before
    assert "not replaced" in capsys.readouterr().err


def test_the_list_itself_is_sealed() -> None:
    frozen = freeze.load()
    assert freeze.sealed(frozen) == []
    section = next(name for name, pins in frozen["sections"].items() if pins)
    shorter = json.loads(json.dumps(frozen))
    shorter["sections"][section].popitem()
    assert "changed" in freeze.sealed(shorter)[0]
    assert "unknown field" in freeze.sealed({**frozen, "note": "0" * 64})[0]

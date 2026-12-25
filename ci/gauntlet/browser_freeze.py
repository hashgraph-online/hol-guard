"""Hold every browser case and browser gate row exactly as it stood (SBP-T014).

``browser_freeze.v1.json`` holds one digest for each browser case of the Gauntlet catalogs and each
browser row of the benign false-positive gate, as they stood before the silent browser protection
work. ``check`` fails when one of them is removed, moved to another section or changed in any field,
its label included.

``case_baseline`` accepts an edit of an ordinary-work case with a reason. This list accepts none: a
new outcome needs a new row in a new named state, next to the old one.

``python -m ci.gauntlet.browser_freeze check`` reports what changed. ``... write`` creates the list
and refuses to replace one that exists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .case_baseline import CATALOGS

ROOT = Path(__file__).resolve().parents[2]
FREEZE = Path(__file__).resolve().parent / "browser_freeze.v1.json"
# The digest of the list as it was frozen. A pin taken out of the list, or added to it, fails here.
SEAL = "80e9de7f9873609a255cefc29827c427d96eb29c82b9764893b8007c109a583c"
SCHEMA = "hol.guard-gauntlet.browser-freeze.v1"
GATE = "tests/fixtures/benign_false_positive_gate.json"
GATE_SECTIONS = ("cases", "mcp_cases")
# The gate lists that excuse a row. A frozen row may leave them, but none may be added.
EXCUSES = ("pending_fix", "pending_pr", "pending_always")
MARK = "browser"


def digest(row: dict[str, Any]) -> str:
    text = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_browser(section: str, row: dict[str, Any]) -> bool:
    """Every connected-server gate row, and any other row that names a browser."""
    return section == f"{GATE}#mcp_cases" or MARK in json.dumps(row).lower()


def sections(root: Path = ROOT) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    for name, key in CATALOGS.items():
        path = f"ci/gauntlet/{name}"
        yield f"{path}#{key}", json.loads((root / path).read_text(encoding="utf-8"))[key]
    gate = json.loads((root / GATE).read_text(encoding="utf-8"))
    for key in GATE_SECTIONS:
        yield f"{GATE}#{key}", gate[key]


def excused(root: Path = ROOT) -> set[str]:
    gate = json.loads((root / GATE).read_text(encoding="utf-8"))
    return {str(row_id) for key in EXCUSES for row_id in gate.get(key, ())}


def build(root: Path = ROOT) -> dict[str, Any]:
    frozen: dict[str, dict[str, str]] = {}
    for section, rows in sections(root):
        held = {row["id"]: digest(row) for row in rows if is_browser(section, row)}
        if held:
            frozen[section] = held
    ids = {row_id for held in frozen.values() for row_id in held}
    return {"schema": SCHEMA, "excused": sorted(ids & excused(root)), "sections": frozen}


def check(freeze: dict[str, Any], root: Path = ROOT) -> list[str]:
    if freeze.get("schema") != SCHEMA:
        return ["unknown browser freeze schema"]
    current = {section: {row["id"]: digest(row) for row in rows} for section, rows in sections(root)}
    errors = []
    ids: set[str] = set()
    for section, held in freeze["sections"].items():
        ids |= held.keys()
        for row_id, pinned in held.items():
            found = current.get(section, {}).get(row_id)
            if found is None:
                errors.append(f"{section}: frozen browser row removed or moved: {row_id}")
            elif found != pinned:
                errors.append(f"{section}: frozen browser row changed: {row_id}")
    for row_id in sorted((ids & excused(root)) - set(freeze["excused"])):
        errors.append(f"{GATE}: frozen browser row newly excused: {row_id}")
    return errors


def sealed(freeze: dict[str, Any]) -> list[str]:
    """Whether the list itself is still the one that was frozen, with nothing added beside it."""
    if freeze.keys() != {"schema", "excused", "sections"}:
        return ["the browser freeze list has a missing or unknown field"]
    if digest(freeze) != SEAL:
        return ["the browser freeze list itself changed; a frozen row is never taken out or judged again"]
    return []


def load(path: Path = FREEZE) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ci.gauntlet.browser_freeze")
    parser.add_argument("command", choices=("check", "write"))
    args = parser.parse_args(argv)
    if args.command == "write":
        if FREEZE.exists():
            print("the browser freeze list exists and is not replaced", file=sys.stderr)
            return 2
        FREEZE.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        return 0
    freeze = load()
    errors = sealed(freeze) or check(freeze)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

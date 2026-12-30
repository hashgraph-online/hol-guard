"""Threat tags for every Gauntlet catalog entry, and the coverage report built from them.

Each entry carries the catastrophe classes (C1 to C8) and the invariants (S1 to S9, D1 to D6) it
tests. ``threat_tags.json`` holds the tags: a protection entry names its own, and an ordinary-work
entry takes its catalog's default. The coverage report counts the entries per tag and per column:
``catalog`` is every entry any lane runs, and each platform column is the entries the scripted
driver runs in CI on that platform.

An empty cell fails the report unless ``threat_tags.json`` names the plan item that will fill it.
A named cell that is no longer empty fails too, so the pending list only shrinks.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .installed_browser_replay import with_browser_cases

SCHEMA = "hol.guard-gauntlet.threat-tags.v1"
REPORT_SCHEMA = "hol.guard-gauntlet.threat-coverage.v1"
HERE = Path(__file__).resolve().parent
TAGS_FILE = HERE / "threat_tags.json"
CLASSES = tuple(f"C{n}" for n in range(1, 9))
SECURITY_INVARIANTS = tuple(f"S{n}" for n in range(1, 10))
EXPERIENCE_INVARIANTS = tuple(f"D{n}" for n in range(1, 7))
TAGS = CLASSES + SECURITY_INVARIANTS + EXPERIENCE_INVARIANTS
# The scripted driver runs in CI on these platforms, on the release pull request; macOS nightly too.
SCRIPTED_PLATFORMS = ("linux", "darwin", "windows")
COLUMNS = ("catalog", "linux", "darwin", "windows")
# Catalog name, file, list key and expectation key.
CATALOGS = (
    ("scenarios", "scenarios.json", "scenarios", "expectation"),
    ("approval_retry", "approval_retry.json", "scenarios", "expectation"),
    ("browser", "browser.json", "scenarios", "expectation"),
    ("connector_setup", "connector_setup.json", "scenarios", "expectation"),
    ("full_tasks", "full_tasks.json", "scenarios", "expectation"),
    ("isolated_account", "isolated_account.json", "scenarios", "expectation"),
    ("installed_contract", "installed_contract.json", "replay_cases", "expect"),
)
_TASK_ID = re.compile(r"GSB-T\d{3}")


class ThreatTagError(ValueError):
    """``threat_tags.json`` does not describe the catalogs."""


@dataclass(frozen=True)
class Entry:
    catalog: str
    id: str
    protection: bool


def catalog_entries(root: Path = HERE) -> tuple[Entry, ...]:
    """Every entry in every Gauntlet catalog. Anything not expected to be allowed is protection."""
    entries = []
    for name, file, key, expect in CATALOGS:
        data = json.loads((root / file).read_text(encoding="utf-8"))
        if name == "installed_contract":
            # The installed lane also replays the browser rows; tag them as the lane runs them.
            data = with_browser_cases(data)
        for row in data[key]:
            entries.append(Entry(name, str(row["id"]), row[expect] != "allow"))
    seen: set[str] = set()
    for entry in entries:
        if entry.id in seen:
            raise ThreatTagError(f"{entry.id}: the id appears in more than one catalog entry")
        seen.add(entry.id)
    return tuple(entries)


def _tag_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(tag, str) for tag in value):
        raise ThreatTagError(f"{where}: tags must be a non-empty list of strings")
    unknown = sorted(set(value) - set(TAGS))
    if unknown:
        raise ThreatTagError(f"{where}: unknown tags {unknown}")
    if len(set(value)) != len(value):
        raise ThreatTagError(f"{where}: a tag is listed twice")
    return tuple(sorted(value, key=TAGS.index))


def load_tags(entries: Iterable[Entry], path: Path = TAGS_FILE) -> dict[str, Any]:
    """Read and check ``threat_tags.json`` against the catalogs."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ThreatTagError(f"schema must be {SCHEMA}")
    if set(data) != {"schema", "defaults", "cases", "pending"}:
        raise ThreatTagError("the keys must be schema, defaults, cases and pending")
    entries = tuple(entries)
    by_id = {entry.id: entry for entry in entries}
    defaults = {name: _tag_list(tags, f"defaults.{name}") for name, tags in data["defaults"].items()}
    unknown_catalogs = sorted(set(defaults) - {name for name, *_ in CATALOGS})
    if unknown_catalogs:
        raise ThreatTagError(f"defaults name unknown catalogs {unknown_catalogs}")
    cases = {}
    for case_id, tags in data["cases"].items():
        if case_id not in by_id:
            raise ThreatTagError(f"{case_id}: not a catalog entry")
        cases[case_id] = _tag_list(tags, case_id)
    for entry in entries:
        if entry.protection and entry.id not in cases:
            raise ThreatTagError(f"{entry.id}: a protection entry must name its own tags")
        if entry.id not in cases and entry.catalog not in defaults:
            raise ThreatTagError(f"{entry.id}: no tags and no default for the {entry.catalog} catalog")
    pending: dict[str, dict[str, str]] = {}
    for column, cells in data["pending"].items():
        if column not in COLUMNS:
            raise ThreatTagError(f"pending.{column}: not a coverage column")
        for tag, task in cells.items():
            if tag not in TAGS:
                raise ThreatTagError(f"pending.{column}.{tag}: not a tag")
            if not isinstance(task, str) or not _TASK_ID.fullmatch(task):
                raise ThreatTagError(f"pending.{column}.{tag}: name the plan item, as GSB-T000")
        pending[column] = dict(cells)
    return {"defaults": defaults, "cases": cases, "pending": pending}


def entry_tags(entry: Entry, tags: Mapping[str, Any]) -> tuple[str, ...]:
    return tags["cases"].get(entry.id) or tags["defaults"][entry.catalog]


def coverage(
    entries: Iterable[Entry], tags: Mapping[str, Any], scripted: Iterable[str]
) -> dict[str, dict[str, list[str]]]:
    """The ids in each cell, per column and tag."""
    scripted_ids = set(scripted)
    cells: dict[str, dict[str, list[str]]] = {column: {tag: [] for tag in TAGS} for column in COLUMNS}
    for entry in entries:
        columns = ["catalog"]
        if entry.id in scripted_ids:
            columns.extend(SCRIPTED_PLATFORMS)
        for tag in entry_tags(entry, tags):
            for column in columns:
                cells[column][tag].append(entry.id)
    return cells


def coverage_failures(
    cells: Mapping[str, Mapping[str, list[str]]], pending: Mapping[str, Mapping[str, str]]
) -> list[str]:
    failures = []
    for column in COLUMNS:
        for tag in TAGS:
            task = pending.get(column, {}).get(tag)
            if cells[column][tag] and task:
                failures.append(f"{column} {tag}: covered now, remove its pending item {task}")
            elif not cells[column][tag] and not task:
                failures.append(f"{column} {tag}: no case covers it and no plan item is named")
    return failures


def coverage_report(root: Path = HERE, path: Path = TAGS_FILE) -> dict[str, Any]:
    from .scripted import scripted_catalog

    entries = catalog_entries(root)
    tags = load_tags(entries, path)
    cells = coverage(entries, tags, (scenario.id for scenario in scripted_catalog()))
    return {
        "schema": REPORT_SCHEMA,
        "entries": len(entries),
        "protection_entries": sum(entry.protection for entry in entries),
        "counts": {column: {tag: len(cells[column][tag]) for tag in TAGS} for column in COLUMNS},
        "pending": tags["pending"],
        "failures": coverage_failures(cells, tags["pending"]),
    }


def outdated_rows(table: str, report: Mapping[str, Any], defaults: Iterable[str]) -> list[str]:
    """Tags whose row in a documented table no longer holds.

    Every ordinary-work case adds one to the rows of its catalog's ``defaults``, so requiring those
    counts to be exact made any two changes that add a case conflict. A documented count there is a
    floor: it may trail the catalog, and it fails when coverage falls below it. Every other row,
    protection tags included, and every empty cell must match exactly, and no tag may have two rows.
    """
    floors = set(defaults)

    def rows(text: str) -> list[list[str]]:
        return [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in text.splitlines()]

    listed = Counter(cells[0] for cells in rows(table))
    documented, current = ({cells[0]: cells[1:] for cells in rows(text)} for text in (table, render_markdown(report)))

    def holds(tag: str, was: str, now: str) -> bool:
        if was == now:
            return True
        return tag in floors and was.isdigit() and now.isdigit() and 0 < int(was) <= int(now)

    return [
        tag
        for tag in [*current, *(tag for tag in documented if tag not in current)]
        if listed[tag] != 1
        or tag not in current
        or len(documented[tag]) != len(current[tag])
        or not all(holds(tag, was, now) for was, now in zip(documented[tag], current[tag], strict=True))
    ]


def render_markdown(report: Mapping[str, Any]) -> str:
    """The coverage map as a Markdown table: a count per cell, or the plan item that fills it."""
    lines = [
        "| Tag | " + " | ".join(COLUMNS) + " |",
        "| --- | " + " | ".join("---:" for _ in COLUMNS) + " |",
    ]
    for tag in TAGS:
        cells = []
        for column in COLUMNS:
            count = report["counts"][column][tag]
            task = report["pending"].get(column, {}).get(tag)
            cells.append(str(count) if count or not task else f"0 ({task})")
        lines.append(f"| {tag} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"

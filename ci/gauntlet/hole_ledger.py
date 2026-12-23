"""The hole ledger: every boundary hole and every loosened stop, with the case that proves its fix.

An entry is closed only when it names a fix and at least one case the scripted lane runs, so the
floor pass (the same case with the sandbox on) proves it on every pull request. An open entry says
what it still owes. Release gate item 8 holds only when no entry is open.
"""

from __future__ import annotations

import json
from collections.abc import Container, Mapping
from pathlib import Path
from typing import Any

LEDGER = Path(__file__).resolve().parent / "hole_ledger.json"
SCHEMA = "hol.guard-gauntlet.hole-ledger.v1"
KINDS = frozenset({"boundary-hole", "loosened-stop", "reliability"})
FINDERS = frozenset({"suite", "live-lane", "review", "user"})
INVARIANTS = frozenset({f"S{number}" for number in range(1, 10)} | {"none"})
BOX_HELD = frozenset({"yes", "no", "not recorded"})
FIELDS = frozenset({"id", "kind", "invariant", "found_by", "summary", "fix", "box_held", "cases", "status", "owed"})


def load_ledger(path: Path = LEDGER) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ValueError("hole ledger has an unknown schema")
    return list(data["entries"])


def _nonempty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def ledger_errors(entries: list[Mapping[str, Any]], catalog: Container[str], scripted: Container[str]) -> list[str]:
    """Each way an entry breaks the ledger's rules; empty when the ledger is well formed."""
    errors, seen = [], set()
    for entry in entries:
        name = str(entry.get("id"))
        if name in seen:
            errors.append(f"{name}: listed twice")
        seen.add(name)
        if unknown := set(entry) - FIELDS:
            errors.append(f"{name}: unknown fields {sorted(unknown)}")
        for field, allowed in (
            ("kind", KINDS),
            ("found_by", FINDERS),
            ("invariant", INVARIANTS),
            ("box_held", BOX_HELD),
            ("status", {"open", "closed"}),
        ):
            if entry.get(field) not in allowed:
                errors.append(f"{name}: {field} must be one of {sorted(allowed)}")
        if not _nonempty_text(entry.get("summary")) or not _nonempty_text(entry.get("fix")):
            errors.append(f"{name}: needs a summary and a fix line")
        cases = list(entry.get("cases", []))
        errors.extend(f"{name}: case {case} is not in any catalog" for case in cases if case not in catalog)
        if entry.get("status") == "closed":
            if not any(case in scripted for case in cases):
                errors.append(f"{name}: closed without a case the scripted lane runs")
            if "owed" in entry:
                errors.append(f"{name}: closed but still lists what it owes")
        elif not _nonempty_text(entry.get("owed")):
            errors.append(f"{name}: open without saying what it owes")
    return errors


def open_entries(entries: list[Mapping[str, Any]]) -> list[str]:
    return [str(entry["id"]) for entry in entries if entry.get("status") != "closed"]

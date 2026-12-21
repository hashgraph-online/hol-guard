"""The narrowing record (GSR-T048): one entry for each stop the program narrowed.

A rule with no entry stays as wide as it is. An entry names the rule, what it released into the
workspace box, every protection case that depends on it, the harmless neighbors that are silent
now, the twins the boundary stops alone, and the floor-gate run that was green. ``stop_change_check``
asks for an entry whenever a change removes or narrows a stop.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

RECORD = Path(__file__).resolve().parents[2] / "docs" / "guard" / "narrowing-record.json"
SCHEMA = "hol.guard-gauntlet.narrowing-record.v1"
FIELDS = frozenset(
    {
        "stop",
        "rule",
        "released_into_box",
        "dependent_cases",
        "neighbors_now_silent",
        "twins_stopped_by_box",
        "floor_gate_run",
        "reason_codes_changed",
        "screens_changed",
    }
)
REQUIRED = FIELDS - {"reason_codes_changed", "screens_changed"}


def load_record(path: Path = RECORD) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ValueError("narrowing record has an unknown schema")
    return list(data["entries"])


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def record_errors(
    entries: list[Mapping[str, Any]], registry: Mapping[str, Any], scenarios: Mapping[str, Mapping[str, Any]]
) -> list[str]:
    """Each way an entry fails its rules; empty when every entry is complete."""
    errors = []
    stops, cases = registry["stops"], registry["cases"]
    for entry in entries:
        name = str(entry.get("stop"))
        if not set(entry) >= REQUIRED or set(entry) - FIELDS:
            errors.append(f"narrowing entry {name} has fields {sorted(entry)}")
            continue
        for field in ("rule", "released_into_box", "floor_gate_run"):
            if not _text(entry[field]):
                errors.append(f"narrowing entry {name} has an empty {field}")
        if name not in stops:
            errors.append(f"narrowing entry {name} names no stop in the registry")
            continue
        held = {case for case, row in cases.items() if row["stop"] == name}
        if set(entry["dependent_cases"]) != held:
            errors.append(f"narrowing entry {name} must list exactly the {len(held)} protection cases the stop holds")
        for field in ("neighbors_now_silent", "twins_stopped_by_box"):
            for case in entry[field]:
                if case not in scenarios:
                    errors.append(f"narrowing entry {name} names {case}, which is not in the catalog")
        if not entry["neighbors_now_silent"]:
            errors.append(f"narrowing entry {name} names no neighbor that is silent now")
    return errors

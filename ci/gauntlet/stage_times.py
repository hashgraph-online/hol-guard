"""Where a contained run's time goes, read back from each scripted case's Guard store.

The sink records, for every contained run it finishes, how long each step around the command took
(``decision``, ``profile_preparation``, ``protected_name_search``, ``root_and_grant_checks``,
``cache_seeding``, on Linux ``box_programs``, ``box_workspace_index``, ``box_system_index``,
``box_mappings`` and ``box_plan``, then ``spawn``, ``sink_receipt``, ``teardown``). The scripted lane
reads those rows after a case and the summary ranks the stages by cost, so an optimization starts from
a number (GSR-T022). A run in a Linux box also says what the box was built from: how often one was
prepared, the files it maps and their bytes, and the kind of place its programs come from, as one of
a few fixed words. No command, path or output is read or kept.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .percentiles import percentile

STORE_FILE = "guard.db"
STAGES = (
    "decision",
    "profile_preparation",
    "protected_name_search",
    "root_and_grant_checks",
    "cache_seeding",
    "box_programs",
    "box_workspace_index",
    "box_system_index",
    "box_mappings",
    "box_plan",
    "spawn",
    "sink_receipt",
    "teardown",
)
BOX_FACTS = "box_facts"
BOX_COUNTS = ("preparations", "mapped_files", "mapped_bytes")
ROOT_CLASSES = ("system", "usr_local", "tool_cache", "home", "workspace", "other")
MAX_RUNS_PER_CASE = 200
SETTLE_SECONDS = 5.0
_QUERY = (
    "select payload_json from guard_events "
    "where event_name = 'contained_run_finished' and payload_json like '%\"stages\"%' "
    "order by occurred_at limit ?"
)


def read_stage_times(guard_home: Path) -> list[dict[str, Any]]:
    """One ``{stage: microseconds}`` row per finished contained run in this Guard home's store.

    A run in a Linux box has its counts under ``box_facts`` as well.

    A missing store, an old schema or a row that does not parse reads as no rows: the report is a
    measurement and never decides anything.
    """
    store = guard_home / STORE_FILE
    if store.is_symlink() or not store.is_file():
        return []
    try:
        connection = sqlite3.connect(f"file:{quote(str(store))}?mode=ro", uri=True, timeout=1.0)
    except sqlite3.Error:
        return []
    rows: list[dict[str, Any]] = []
    try:
        for (text,) in connection.execute(_QUERY, (MAX_RUNS_PER_CASE,)):
            row = _run_row(text)
            if row:
                rows.append(row)
    except sqlite3.Error:
        return rows
    finally:
        connection.close()
    return rows


def await_stage_times(
    guard_home: Path,
    expected: int,
    *,
    timeout: float = SETTLE_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict[str, Any]]:
    """The rows once ``expected`` runs have one, or what is there after a bounded wait.

    The writer takes the records one after another, and a run that was refused has none.
    """
    deadline = time.monotonic() + timeout
    while True:
        rows = read_stage_times(guard_home)
        if len(rows) >= expected or time.monotonic() >= deadline:
            return rows
        sleep(0.25)


def _run_row(text: Any) -> dict[str, Any]:
    try:
        payload = json.loads(text) if isinstance(text, str) else None
    except ValueError:
        return {}
    stages = payload.get("stages") if isinstance(payload, dict) else None
    if not isinstance(stages, dict):
        return {}
    row: dict[str, Any] = {}
    for name in STAGES:
        entry = stages.get(name)
        micros = entry.get("micros") if isinstance(entry, dict) else None
        if type(micros) is int and micros >= 0:
            row[name] = micros
    facts = _box_facts(payload.get(BOX_FACTS))
    if facts:
        row[BOX_FACTS] = facts
    return row


def _box_facts(value: Any) -> dict[str, Any]:
    """The counts and fixed words of one run's box; anything else in the record is left out."""
    if not isinstance(value, dict):
        return {}
    facts: dict[str, Any] = {name: value[name] for name in BOX_COUNTS if type(value.get(name)) is int}
    roots = value.get("runtime_roots")
    if isinstance(roots, list):
        facts["runtime_roots"] = [name for name in ROOT_CLASSES if name in roots]
    return facts


def rank_stages(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every stage with p50 and p95 per run in milliseconds, most expensive p50 first.

    Runs that never timed a stage count for none of it, as in ``hol-guard metrics``.
    """
    samples: dict[str, list[int]] = {name: [] for name in STAGES}
    for case in cases:
        for run in case.get("box_stages") or []:
            for name, micros in run.items():
                if name in samples and type(micros) is int:
                    samples[name].append(micros)
    ranked = [
        {
            "stage": name,
            "runs": len(values),
            "p50_ms": round(percentile(values, 0.5) / 1000, 3) if values else None,
            "p95_ms": round(percentile(values, 0.95) / 1000, 3) if values else None,
            "total_ms": round(sum(values) / 1000, 3),
        }
        for name, values in samples.items()
    ]
    ranked.sort(key=lambda row: (row["p50_ms"] is None, -(row["p50_ms"] or 0.0), row["stage"]))
    return ranked

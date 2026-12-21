"""Where a contained run's time goes, read back from each scripted case's Guard store.

The sink records, for every contained run it finishes, how long each step around the command took
(``decision``, ``profile_preparation``, ``protected_name_search``, ``root_and_grant_checks``,
``cache_seeding``, ``spawn``, ``sink_receipt``, ``teardown``). The scripted lane reads those rows
after a case and the summary ranks the stages by cost, so an optimization starts from a number
(GSR-T022). Counts and microsecond totals only: no command, path or output is read or kept.
"""

from __future__ import annotations

import json
import math
import sqlite3
from pathlib import Path
from typing import Any

STORE_FILE = "guard.db"
STAGES = (
    "decision",
    "profile_preparation",
    "protected_name_search",
    "root_and_grant_checks",
    "cache_seeding",
    "spawn",
    "sink_receipt",
    "teardown",
)
MAX_RUNS_PER_CASE = 200
_QUERY = (
    "select payload_json from guard_events "
    "where event_name = 'contained_run_finished' and payload_json like '%\"stages\"%' "
    "order by occurred_at limit ?"
)


def read_stage_times(guard_home: Path) -> list[dict[str, int]]:
    """One ``{stage: microseconds}`` row per finished contained run in this Guard home's store.

    A missing store, an old schema or a row that does not parse reads as no rows: the report is a
    measurement and never decides anything.
    """
    store = guard_home / STORE_FILE
    if store.is_symlink() or not store.is_file():
        return []
    try:
        connection = sqlite3.connect(f"file:{store}?mode=ro", uri=True, timeout=1.0)
    except sqlite3.Error:
        return []
    rows: list[dict[str, int]] = []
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


def _run_row(text: Any) -> dict[str, int]:
    try:
        payload = json.loads(text) if isinstance(text, str) else None
    except ValueError:
        return {}
    stages = payload.get("stages") if isinstance(payload, dict) else None
    if not isinstance(stages, dict):
        return {}
    row: dict[str, int] = {}
    for name in STAGES:
        entry = stages.get(name)
        micros = entry.get("micros") if isinstance(entry, dict) else None
        if type(micros) is int and micros >= 0:
            row[name] = micros
    return row


def _nearest_rank(values: list[int], fraction: float) -> int:
    ordered = sorted(values)
    return ordered[max(1, math.ceil(len(ordered) * fraction)) - 1]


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
            "p50_ms": round(_nearest_rank(values, 0.5) / 1000, 3) if values else None,
            "p95_ms": round(_nearest_rank(values, 0.95) / 1000, 3) if values else None,
            "total_ms": round(sum(values) / 1000, 3),
        }
        for name, values in samples.items()
    ]
    ranked.sort(key=lambda row: (row["p50_ms"] is None, -(row["p50_ms"] or 0.0), row["stage"]))
    return ranked


def describe_store(guard_home: Path) -> str:
    """One diagnostic line: whether the store exists and how many events of each name it holds."""
    store = guard_home / STORE_FILE
    if store.is_symlink() or not store.is_file():
        return "store=missing"
    try:
        connection = sqlite3.connect(f"file:{store}?mode=ro", uri=True, timeout=1.0)
        try:
            counts = connection.execute(
                "select event_name, count(*) from guard_events group by event_name order by 2 desc limit 12"
            ).fetchall()
            failed = connection.execute(
                "select payload_json from guard_events where event_name='contained_run_failed' limit 2"
            ).fetchall()
        finally:
            connection.close()
    except sqlite3.Error as error:
        return f"store=unreadable {type(error).__name__}"
    line = "store=ok " + ", ".join(f"{name}:{count}" for name, count in counts)
    for (payload,) in failed:
        line += "\n  failed: " + str(payload)[:900]
    return line

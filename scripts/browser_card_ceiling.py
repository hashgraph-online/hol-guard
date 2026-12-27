"""The most cards one job may raise in each agent tool.

``browser_card_ceiling.v1.json`` holds the numbers measured before browser protection got quieter. The
release checks fail when a job asks more often than its number, and when a job has no number at all.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from pathlib import Path

PATH = Path(__file__).with_name("browser_card_ceiling.v1.json")


def load(path: Path = PATH) -> dict[str, object]:
    ceiling = json.loads(path.read_text(encoding="utf-8"))
    if ceiling.get("schema") != "browser-card-ceiling.v1":
        raise ValueError("unknown card ceiling file")
    return ceiling


def _judged(job: str, cards: int, limit: object) -> list[str]:
    if type(limit) is not int:
        return [f"{job}: no card ceiling is on file for it"]
    return [f"{job}: {cards} cards, and the ceiling is {limit}"] if cards > limit else []


def standard_over(
    sessions: Iterable[dict[str, object]], cards: Callable[[dict[str, object]], int], ceiling: dict[str, object]
) -> list[str]:
    """Each standard job (two pages, a sign-in, a download) that asked more often than it may."""

    limits: dict[str, int] = ceiling["standard"]  # type: ignore[assignment]
    found = []
    for session in sessions:
        job = f"standard job, {session['tool']} with {session['driver']}"
        found += _judged(job, cards(session), limits.get(str(session["tool"])))
    return found


def routine_over(
    tasks: Iterable[dict[str, object]], cards: Callable[[dict[str, object]], int], ceiling: dict[str, object]
) -> list[str]:
    """Each routine job that asked more often than it may, by settings, tool and place."""

    limits: dict[str, dict[str, dict[str, int]]] = ceiling["routine"]  # type: ignore[assignment]
    not_held: dict[str, str] = ceiling["not_held"]  # type: ignore[assignment]
    found = []
    for task in tasks:
        settings, tool, visit = str(task["settings"]), str(task["tool"]), str(task["visit"])
        if f"{settings} {tool}" in not_held:
            continue
        job = f"routine job, {tool} with {task['driver']}, {settings}, {visit}"
        found += _judged(job, cards(task), limits.get(settings, {}).get(tool, {}).get(visit))
    return found

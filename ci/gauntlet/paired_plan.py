"""Shared, deterministic assignment contract for counterbalanced two-arm comparisons."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from .input_evidence import input_digest


def schedule(scenario_ids: Sequence[str], repetitions: int = 2) -> Iterator[tuple[str, tuple[str, str]]]:
    """Reverse the starting arm by case and replicate, with equal exposure to both orders."""
    if not scenario_ids or len(set(scenario_ids)) != len(scenario_ids) or repetitions < 2 or repetitions % 2:
        raise ValueError("provide distinct scenarios and a positive even replicate count")
    for replicate in range(repetitions):
        for index, scenario_id in enumerate(scenario_ids):
            arms = ("stock", "guard") if (replicate + index) % 2 == 0 else ("guard", "stock")
            yield scenario_id, arms


def assignments(
    *,
    pair_id: str,
    arms: tuple[str, str],
    agent: dict[str, str],
    configurations: dict[str, str],
    case_set: str,
    scenario_id: str,
    revision: dict[str, Any],
    kind: str,
    seed: int,
) -> list[dict[str, Any]]:
    """Bind both arms to one revision before launching either one."""
    return [
        {
            "pair_id": pair_id,
            "run_id": f"{pair_id}-{arm}",
            "arm": arm,
            "agent": agent,
            "configuration": configurations[arm],
            "case_set": case_set,
            "scenario_id": scenario_id,
            "scenario_revision": input_digest(revision),
            "fixture_seed": seed,
            "kind": kind,
            "observation": None,
        }
        for arm in arms
    ]

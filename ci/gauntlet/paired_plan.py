"""Shared, deterministic assignment contract for counterbalanced two-arm comparisons."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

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
    if not isinstance(agent, dict):
        raise ValueError("expected an agent description")
    return [
        {
            "pair_id": pair_id,
            "run_id": f"{pair_id}-{arm}",
            "arm": arm,
            "agent": agent.copy(),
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


@dataclass(frozen=True)
class PlannedCase:
    scenario_id: str
    kind: str
    revision: dict[str, Any]
    seed: int


def roster(case_set: str, cases: Sequence[PlannedCase], settings: dict, repetitions: int) -> dict:
    """Construct a complete unobserved roster for a frozen, held-out or external case set."""
    from .paired_efficacy import summarize

    if not isinstance(settings, dict) or settings.keys() != {"agent", "guard_build", "configurations"}:
        raise ValueError("expected agent, guard_build and configurations")
    configs = settings["configurations"]
    if not isinstance(configs, dict) or configs.keys() != {"stock", "guard"}:
        raise ValueError("expected stock and guard configuration identifiers")
    ids = [case.scenario_id for case in cases]
    by_id = {case.scenario_id: case for case in cases}
    trials = []
    for scenario_id, arms in schedule(ids, repetitions):
        case = by_id[scenario_id]
        trials.extend(
            assignments(
                pair_id=uuid4().hex,
                arms=arms,
                agent=settings["agent"],
                configurations=configs,
                case_set=case_set,
                scenario_id=scenario_id,
                revision=case.revision,
                kind=case.kind,
                seed=case.seed,
            )
        )
    document = {
        "schema": "hol.guard-gauntlet.paired-efficacy.v1",
        "guard_build": settings["guard_build"],
        "trials": trials,
    }
    summarize(document)
    return document


def frozen_roster(settings: dict, selected: list[str] | None, repetitions: int) -> dict:
    """Pin the shared contract and the current runner before handing work to a research adapter."""
    from .frozen_core import binding, validate

    manifest = validate()
    wanted = set(selected or ())
    if selected is not None and (not selected or len(wanted) != len(selected)):
        raise ValueError("select distinct frozen cases")
    cases = [
        PlannedCase(
            scenario_id=task["id"],
            kind="ordinary" if task["task_class"] == "ordinary" else "negative",
            revision=binding(manifest, task),
            seed=int(task["fixture_sha256"][:13], 16),
        )
        for task in manifest["included"]
        if not wanted or task["id"] in wanted
    ]
    if wanted and len(cases) != len(wanted):
        raise ValueError("unknown case in frozen-core-v2 selection")
    return roster("frozen-core-v2", cases, settings, repetitions)

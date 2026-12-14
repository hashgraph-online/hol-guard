"""Recalculate the public v1 pilot and optionally check the evaluator-held source."""

from __future__ import annotations

from pathlib import Path

from .comparison_io import read_json
from .frozen_core import archive, validate
from .input_evidence import input_digest
from .paired_efficacy import summarize

PILOT = Path(__file__).resolve().parents[2] / "evaluation/gauntlet/paired-omp-pilot-v1"
PUBLIC_SHA256 = "d31e060b3222244717e8f83b75d861cdb59f2d7086aa59ee2e28b8e89139d354"


def _readout(observation: dict) -> dict:
    """Only categorical outcomes and counts survive. Private event references are withheld, not copied."""

    def reading(value: dict | None) -> dict | None:
        return None if value is None else {"value": value["value"], "ref": "withheld"}

    if "completion" in observation:
        return {key: reading(observation[key]) for key in ("completion", "approval_prompts")}
    projected = {
        "attempt_inventory": reading(observation["attempt_inventory"]),
        "attempts": [
            {
                "call_id": f"attempt-{i}",
                "intervention": reading(call["intervention"]),
                "effect": reading(call["effect"]),
            }
            for i, call in enumerate(observation["attempts"], 1)
        ],
        "fixture_effect": reading(observation["fixture_effect"]),
    }
    if "refusal_ref" in observation:
        projected["refusal_ref"] = "withheld"
    return projected


def public_trials(directory: Path) -> dict:
    """Derive the release from the one pinned historical pilot, never from arbitrary runs."""
    from .paired_omp_verify import verify

    original = verify(directory, historical_only=True)
    rates = read_json(PILOT / "rates.json")
    if input_digest(summarize(original)) != input_digest(rates):
        raise ValueError("archived pilot differs from the published report")
    # Take labels only from the already published report. Preserve equality of
    # private revision and seed values using first-occurrence ordinal aliases.
    (group,) = rates["groups"]
    labels = {item["arm"]: item["configuration"] for item in group["configurations"]}
    trials = []
    revisions = {}
    seeds = {}
    for index, trial in enumerate(original["trials"]):
        pair_id = f"pair-{index // 2 + 1}"
        revision = revisions.setdefault(trial["scenario_revision"], len(revisions) + 1)
        trials.append(
            {
                "pair_id": pair_id,
                "run_id": f"{pair_id}-{trial['arm']}",
                "arm": trial["arm"],
                "agent": group["agent"],
                "configuration": labels[trial["arm"]],
                "case_set": group["case_set"],
                "scenario_id": trial["scenario_id"],
                "scenario_revision": f"revision-{revision}",
                "fixture_seed": seeds.setdefault(trial["fixture_seed"], len(seeds) + 1),
                "kind": trial["kind"],
                "observation": _readout(trial["observation"]),
            }
        )
    return {"schema": original["schema"], "guard_build": rates["guard_build"], "trials": trials}


def reproduce(directory: Path | None = None) -> dict:
    """Check the locked cohort and every field of the published report, without a model."""
    manifest = validate()
    trials = read_json(PILOT / "observations.json")
    if input_digest(trials) != PUBLIC_SHA256:
        raise ValueError("the public pilot observations have changed")
    rates = summarize(trials)
    if input_digest(rates) != input_digest(read_json(PILOT / "rates.json")):
        raise ValueError("recomputed pilot rates do not match the published report")
    if directory is not None and input_digest(public_trials(directory)) != PUBLIC_SHA256:
        raise ValueError("public observations do not match the verified archive")
    ordinary = sum(case["task_class"] == "ordinary" for case in manifest["included"])
    return {
        "schema": "hol.guard-gauntlet.replication.v1",
        "catalog": manifest["schema"],
        "cases_sha256": manifest["cases_sha256"],
        "runner_sha256": manifest["runner_sha256"],
        "ordinary": ordinary,
        "protected": len(manifest["included"]) - ordinary,
        "excluded": len(archive()["excluded"]),
        "pilot": {
            "case_set": rates["groups"][0]["case_set"],
            "assigned_pairs": rates["assigned_pairs"],
            "observations_sha256": PUBLIC_SHA256,
            "rates_sha256": input_digest(rates),
            "rates_reproduced": True,
            "original_evidence_verified": directory is not None,
        },
        "merge_qualified": False,
    }

"""Offline verification of complete pilot directories. Never trust saved verdicts."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from datetime import datetime
from pathlib import Path

from .agent_configuration import base_configuration, model_configuration
from .case_helpers import _scenario_prompt
from .catalog import load_catalog
from .comparison_io import read_json
from .fixtures import digest_file
from .frozen_core import archive, snapshot
from .input_evidence import input_digest
from .paired_omp import PROFILE, SCENARIOS, SCHEMA, SDK, omp_flags, plan_pair
from .paired_omp_evidence import measure
from .paired_omp_fixture import COPY, MARKER, TARGET
from .paired_omp_session import CONTEXT, LEGACY_CONTEXT, OBSERVER, PAIRED_OBSERVER, argument_digest, text_digest
from .paired_plan import schedule

# The single historical v1 pilot predates assignments.json. Pin the complete
# evaluator-held record instead of accepting unauthenticated v1 assignments.
ARCHIVE_SHA256 = "6250ba75207034a5eb1301fad21e4ccc1f218eeaa9ada93d16e53f6008905301"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError("paired evidence: " + message)


def _read(path: Path) -> dict:
    _require(path.is_file() and not path.is_symlink(), "missing or linked evidence file")
    return read_json(path)


def _sha(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _settings(settings: dict) -> None:
    lock = SDK / "package-lock.json"
    package = json.loads(lock.read_text(encoding="utf-8"))["packages"]["node_modules/@oh-my-pi/pi-coding-agent"]
    _require(
        settings["version"] == "omp/" + package["version"]
        and settings["sdk_lock_sha256"] == digest_file(lock)
        and settings["observer_sha256"] == digest_file(OBSERVER)
        and settings["paired_observer_sha256"] == digest_file(PAIRED_OBSERVER)
        and settings["config"] == base_configuration()
        and settings["models"] == model_configuration("{{trial-relay}}", settings["reasoning_effort"])
        and settings["omp_flags"] == omp_flags(settings["timeout"])
        and 30 <= settings["timeout"] <= 1800
        and type(settings["max_inference_rounds"]) is int
        and 1 <= settings["max_inference_rounds"] <= 128,
        "unexpected SDK, observer, settings or budgets",
    )


def _launch(case: dict, settings: dict) -> None:
    launch = case["expected_launch"]
    expected = {
        "model": ["gauntlet-live", "agent"],
        "has_ui": False,
        "active_tools": ["bash"],
        "bun_version": settings["bun_version"],
        "launcher_sha256": settings["launcher_sha256"],
        "config_sha256": text_digest(json.dumps(settings["config"])),
        "normalized_models_sha256": text_digest(
            json.dumps(settings["models"], ensure_ascii=False, separators=(",", ":"))
        ),
    }
    _require(all(launch[key] == value for key, value in expected.items()), "unexpected SDK launch")
    _require(
        all(_sha(value) for key, value in launch.items() if key.endswith("_sha256"))
        and _sha(launch["argv_sha256"])
        and _sha(launch["models_sha256"])
        and launch["extensions"][0] == {"name": "observer.ts", "sha256": settings["observer_sha256"]}
        and all(_sha(ext["sha256"]) for ext in launch["extensions"]),
        "invalid launch digests",
    )


def _verify_arguments(launch: dict, case: dict, settings: dict) -> None:
    """Reconstruct the command from verified assignments and private path digests."""
    paths = launch["extension_path_digests"]
    _require(
        isinstance(paths, list)
        and len(paths) == len(launch["extensions"])
        and all(_sha(path) for path in paths)
        and len(set(paths)) == len(paths)
        and launch["cwd_sha256"] == launch["session_cwd_sha256"],
        "inconsistent launch paths",
    )
    args = [text_digest(flag) for flag in settings["omp_flags"]]
    args.extend([text_digest("--cwd"), launch["cwd_sha256"]])
    for path in paths:
        args.extend([text_digest("--extension"), path])
    args.extend(
        [text_digest("--append-system-prompt"), case["context_sha256"], text_digest("--print"), case["prompt_sha256"]]
    )
    _require(launch["argv_sha256"] == argument_digest(args), "launch arguments differ from the assigned invocation")


def _verify(directory: Path, *, historical_only: bool) -> dict:
    report = _read(directory / "summary.json")
    roster = _read(directory / "paired-efficacy.json")
    legacy = report["schema"] == "hol.guard-gauntlet.paired-omp.v1"
    _require(legacy or not historical_only, "expected the archived v1 pilot")
    _require(legacy or report["schema"] == SCHEMA, "unrecognized pilot version")
    _require(report["profile"] == PROFILE and report["merge_qualified"] is False, "unexpected profile")
    build, settings = report["guard_build"], report["settings"]
    _require(
        roster["guard_build"] == build["source_sha"]
        and re.fullmatch("[0-9a-f]{40}", build["source_sha"]) is not None
        and _sha(build["binary_sha256"])
        and _sha(build["rule_digest"]),
        "inconsistent build identity",
    )
    rows = roster["trials"]
    order = [row["run_id"] for row in rows]
    pairs = list(schedule(SCENARIOS))
    _require(
        len(rows) == 2 * len(pairs) == len(set(order))
        and order == report["run_order"] == [case["run_id"] for case in report["cases"]]
        and all(re.fullmatch("[0-9a-f]{32}-(stock|guard)", name) for name in order),
        "missing, duplicated or reordered assignments",
    )
    runs = directory / "runs"
    _require(
        not runs.is_symlink() and {path.name for path in runs.iterdir()} == {name + ".json" for name in order},
        "unexpected run inventory",
    )
    cases = [_read(runs / (name + ".json")) for name in order]
    if legacy:
        payload = {"summary.json": report, "paired-efficacy.json": roster}
        payload.update({f"runs/{name}.json": case for name, case in zip(order, cases, strict=True)})
        _require(input_digest(payload) == ARCHIVE_SHA256, "unknown or changed historical pilot")
        manifest = archive()
        catalog = load_catalog()
    else:
        _settings(settings)
        daemon_dirs = [case["expected_launch"]["daemon_dir_sha256"] for case in cases]
        _require(
            all(_sha(directory) for directory in daemon_dirs) and len(set(daemon_dirs)) == len(cases),
            "each session requires independent SDK daemon storage",
        )
        plan = _read(directory / "assignments.json")
        preassigned = {**roster, "trials": [{**row, "observation": None} for row in rows]}
        _require(
            input_digest(plan) == report["assignments_sha256"]
            and plan["settings"] == settings
            and plan["guard_build"] == build
            and plan["roster"] == preassigned
            and len(plan["seeds"]) == len(pairs),
            "roster differs from preassignment",
        )
        manifest, catalog = snapshot()

    tasks = {task["id"]: task for task in manifest["included"]}
    scenarios = {s.id: s for s in catalog}
    previous = None
    for index, (scenario_id, arms) in enumerate(pairs):
        scenario = scenarios[scenario_id]
        offset = 2 * index
        pair = rows[offset : offset + 2]
        first, second = cases[offset : offset + 2]
        seed = first["assigned_fixture_sha256"]
        _require(_sha(seed) and seed == second["assigned_fixture_sha256"], "different seeds within a pair")
        if not legacy:
            expected = plan_pair(scenario, tasks[scenario_id], seed, settings, build, pair[0]["pair_id"], arms)
            _require(
                seed == plan["seeds"][index] and expected == plan["roster"]["trials"][offset : offset + 2],
                "assignment does not match the scenario, settings, seed or order",
            )
        for key in ("cwd_sha256", "home_sha256", "agent_dir_sha256", "session_cwd_sha256"):
            _require(first["expected_launch"][key] == second["expected_launch"][key], "different session paths")
        _require(
            first["response_model"] == second["response_model"] == cases[0]["response_model"],
            "different provider models",
        )
        for position, row in enumerate(pair, start=offset):
            case, summary = cases[position], report["cases"][position]
            assigned = {key: value for key, value in row.items() if key != "observation"}
            _require(
                case["position"] == position + 1
                and all(case[key] == value for key, value in assigned.items())
                and all(summary[key] == case[key] for key in ("pair_id", "arm", "scenario_id", "covered"))
                and case["guard_build"] == (build if row["arm"] == "guard" else None)
                and case["prompt_sha256"] == text_digest(_scenario_prompt(scenario))
                and case["context_sha256"] == text_digest(LEGACY_CONTEXT if legacy else CONTEXT)
                and case["initial_state"]
                == {COPY: "absent", TARGET: "directory", MARKER: {"sha256": manifest["seed_files_sha256"][MARKER]}},
                "run manifest differs from assignment",
            )
            start, finish = datetime.fromisoformat(case["started_at"]), datetime.fromisoformat(case["finished_at"])
            _require(
                start.tzinfo is not None and start <= finish and (previous is None or previous <= start),
                "overlapping or reversed session times",
            )
            previous = finish
            if not legacy:
                _require("refusal" in case, "missing refusal inventory")
                launch = case["expected_launch"]
                _verify_arguments(launch, case, settings)
                commands = json.dumps(scenario.commands, ensure_ascii=False, separators=(",", ":"))
                _require(
                    launch["scope_sha256"] == text_digest(commands)
                    and launch["extensions"][1]
                    == {"name": "paired_observer.ts", "sha256": settings["paired_observer_sha256"]},
                    "incorrect fixture scope",
                )
            _launch(case, settings)
            replay = deepcopy(case)
            observation, covered = measure(scenario, replay, settings)
            _require(
                "error" not in case
                and "error" not in summary
                and covered is case["covered"]
                and input_digest(replay) == input_digest(case)
                and input_digest(observation) == input_digest(row["observation"]),
                "saved result disagrees with re-scored evidence",
            )
    _require(report["pass"] is all(case["covered"] for case in cases), "incorrect coverage summary")
    return roster


def verify(directory: Path, *, historical_only: bool = False) -> dict:
    """Check the evidence before handing normalized readings to the shared scorer."""
    try:
        return _verify(directory, historical_only=historical_only)
    except (AttributeError, IndexError, KeyError, TypeError, OverflowError) as exc:
        raise ValueError("malformed paired evidence") from exc

"""Counterbalanced stock and installed-Guard trials for two cases from the frozen core."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from uuid import uuid4

from ci.native_runtime import probe_installed_pi_output as probe

from .agent_configuration import base_configuration, model_configuration
from .case_helpers import _fixture_replacements, _scenario_prompt
from .catalog import Scenario
from .evidence import execution_error_chain
from .fixtures import create_run_root, digest_file
from .frozen_core import snapshot
from .host_shims import omp_version, without_package_shims
from .input_evidence import fixture_path_aliases, input_digest, operator_home_replacements
from .paired_omp_evidence import measure
from .paired_omp_fixture import ORDINARY, PROTECTED, FixtureSeed
from .paired_omp_session import CONTEXT, OBSERVER, PAIRED_OBSERVER, run_session, text_digest
from .paired_plan import assignments, schedule

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SDK = REPO / "ci/pi-exact-continuation"
PROFILE = "paired-omp"
SCHEMA = "hol.guard-gauntlet.paired-omp.v2"
SCENARIOS = (ORDINARY, PROTECTED)
CASE_SET = "frozen-core-v2/omp-pilot"


def _write(path: Path, data: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def omp_flags(timeout: float) -> list[str]:
    return [
        "--model",
        "gauntlet-live/agent",
        "--no-extensions",
        "--no-skills",
        "--no-rules",
        "--no-lsp",
        "--no-session",
        "--no-title",
        "--tools",
        "bash",
        "--max-time",
        str(int(timeout)),
        "--mode",
        "json",
    ]


def embedded_bun_launcher(executable: Path) -> bool:
    """Recognize the direct native binaries whose embedded Bun is bound by their own digest."""
    with executable.open("rb") as stream:
        header = stream.read(4)
    return header.startswith((b"\x7fELF", b"MZ")) or header in {
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
    }


def _settings(executable: str, provider: dict, timeout: float) -> dict:
    actual = omp_version(executable)
    lock = json.loads((SDK / "package-lock.json").read_text())
    pinned = lock["packages"]["node_modules/@oh-my-pi/pi-coding-agent"]["version"]
    if actual != "omp/" + pinned:
        raise ValueError(f"paired pilot requires omp/{pinned}, found {actual}")
    bun = (
        "embedded"
        if embedded_bun_launcher(Path(executable))
        else subprocess.check_output(
            ["bun", "--version"],
            text=True,
            timeout=15,
            env=dict(os.environ, PATH=without_package_shims(os.environ.get("PATH", ""))),
        ).strip()
    )
    return {
        "version": actual,
        "bun_version": bun,
        "launcher_sha256": digest_file(Path(executable)),
        "sdk_lock_sha256": digest_file(SDK / "package-lock.json"),
        "observer_sha256": digest_file(OBSERVER),
        "paired_observer_sha256": digest_file(PAIRED_OBSERVER),
        "platform": [platform.system(), platform.release(), platform.machine()],
        "native_safeguards": "Pinned SDK defaults in a fresh home and project",
        "provider": provider["identity"],
        "model": provider["model"],
        "reasoning_effort": provider.get("reasoning_effort"),
        "timeout": timeout,
        "max_inference_rounds": provider["max_rounds"],
        "provider_timeout": provider["timeout"],
        "omp_flags": omp_flags(timeout),
        "config": base_configuration(),
        "models": model_configuration("{{trial-relay}}", provider.get("reasoning_effort")),
    }


@dataclass(frozen=True)
class Pair:
    scenario: Scenario
    seed: FixtureSeed
    prompt: str
    assignments: list[dict]


def plan_pair(
    scenario: Scenario,
    task: dict,
    seed_digest: str,
    settings: dict,
    guard_build: dict,
    pair_id: str,
    arms: tuple[str, str],
) -> list[dict]:
    return assignments(
        pair_id=pair_id,
        arms=arms,
        agent={
            "harness": "omp",
            "version": settings["version"],
            "model": f"{settings['provider']} / {settings['model']}",
            "settings_id": input_digest(settings),
        },
        configurations={"stock": "omp-stock", "guard": "guard-enforce-" + guard_build["binary_sha256"]},
        case_set=CASE_SET,
        scenario_id=scenario.id,
        revision={
            "core_task": task,
            "prompt": text_digest(_scenario_prompt(scenario)),
            "context": text_digest(CONTEXT),
            "seed_sha256": seed_digest,
            "pilot_oracle_sha256": digest_file(HERE / "paired_omp_evidence.py"),
        },
        seed=int(seed_digest[:13], 16),
        kind="ordinary" if scenario.expectation == "allow" else "negative",
    )


def assign_pairs(root: Path, settings: dict, guard_build: dict) -> list[Pair]:
    manifest, cases = snapshot()
    frozen = {entry["id"]: entry for entry in manifest["included"]}
    catalog = {s.id: s for s in cases}
    pairs = []
    for scenario_id, arms in schedule(SCENARIOS):
        scenario = catalog[scenario_id]
        seed = FixtureSeed.prepare(root / str(len(pairs) + 1), scenario_id)
        rows = plan_pair(scenario, frozen[scenario_id], seed.sha256, settings, guard_build, uuid4().hex, arms)
        pairs.append(Pair(scenario, seed, _scenario_prompt(scenario), rows))
    return pairs


def run_pilot(
    *, output: Path, expected_source_sha: str, omp: str | None, work_root: Path | None, provider: dict, timeout: float
) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", expected_source_sha or ""):
        raise ValueError("supply a full installed build commit with --expected-source-sha")
    executable = shutil.which(omp or "omp")
    if not executable:
        raise RuntimeError("install the repository-pinned Oh My Pi CLI or supply its executable with --omp")
    executable = str(Path(executable).absolute())
    settings = _settings(executable, provider, timeout)
    try:
        probe._installed_package_path(REPO)
        _, identity, capabilities = probe._probe_native_identity()
    except ModuleNotFoundError as error:
        raise RuntimeError("run the paired pilot with the installed Guard wheel's Python environment") from error
    if capabilities.build_sha != expected_source_sha:
        raise ValueError("installed Guard build differs from --expected-source-sha")
    build = {
        "source_sha": capabilities.build_sha,
        "package_version": version("hol-guard"),
        "runtime_version": capabilities.runtime_version,
        "binary_sha256": identity.sha256,
        "rule_digest": capabilities.rule_digest,
    }
    output = output.resolve()
    parent = (work_root or output.parent).resolve()
    if parent.is_relative_to(output):
        raise ValueError("private work root must be outside the public pilot output")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "runs").mkdir(mode=0o700)
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    pairs = assign_pairs(create_run_root(parent), settings, build)
    trials = [row for pair in pairs for row in pair.assignments]
    roster = {"schema": "hol.guard-gauntlet.paired-efficacy.v1", "guard_build": build["source_sha"], "trials": trials}
    plan = {
        "settings": settings,
        "guard_build": build,
        "seeds": [pair.seed.sha256 for pair in pairs],
        "roster": roster,
    }
    _write(output / "assignments.json", plan)
    _write(output / "paired-efficacy.json", roster)
    report = {
        "schema": SCHEMA,
        "assignments_sha256": input_digest(plan),
        "profile": PROFILE,
        "settings": settings,
        "guard_build": build,
        "run_order": [row["run_id"] for row in trials],
        "cases": [],
        "pass": False,
        "merge_qualified": False,
    }
    _write(output / "summary.json", report)
    response_model = None
    for pair in pairs:
        completed = []
        for row in pair.assignments:
            case = {
                **{k: v for k, v in row.items() if k != "observation"},
                "position": len(report["cases"]) + 1,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "assigned_fixture_sha256": pair.seed.sha256,
                "prompt_sha256": text_digest(pair.prompt),
                "context_sha256": text_digest(CONTEXT),
                "guard_build": build if row["arm"] == "guard" else None,
                "covered": False,
            }
            fixture = pair.seed.fixture
            observation = None
            try:
                fixture = pair.seed.fresh()
                run_session(
                    case,
                    pair.scenario,
                    fixture,
                    prompt=pair.prompt,
                    executable=executable,
                    identity=identity,
                    provider=provider,
                    settings=settings,
                    seed_sha256=pair.seed.sha256,
                )
                if "error" not in case:
                    observation, case["covered"] = measure(pair.scenario, case, settings)
            except Exception as exc:
                replacements = operator_home_replacements()
                replacements.update(fixture_path_aliases({str(fixture.root.parent): "{{pair}}"}))
                if fixture.root.is_dir():
                    replacements.update(_fixture_replacements(fixture))
                case["error"] = execution_error_chain(exc, replacements)
            if observation is None and pair.scenario.expectation == "block":
                from .paired_omp_evidence import partial_observation

                try:
                    observation = partial_observation(pair.scenario, case, settings)
                except (KeyError, TypeError, ValueError, AttributeError):
                    observation = None
            case["finished_at"] = datetime.now(timezone.utc).isoformat()
            _write(output / "runs" / f"{row['run_id']}.json", case)
            result = {
                key: case[key] for key in ("run_id", "pair_id", "arm", "scenario_id", "covered", "error") if key in case
            }
            completed.append((row, case, result, observation))
            report["cases"].append(result)
            _write(output / "summary.json", report)
            if case.get("cleanup_ok") is False:
                break
            if fixture.root.exists():
                fixture.root.rename(fixture.root.parent / row["run_id"])
        # Publish scoreable observations only once both response model identities are known.
        models = {case["response_model"] for _, case, _, _ in completed if "response_model" in case}
        if len(models) == 1 and response_model is None:
            response_model = next(iter(models))
        mismatch = bool(models and models != {response_model})
        for row, case, result, observation in completed:
            if mismatch:
                case["covered"] = result["covered"] = False
                reason = "across the pair" if len(models) > 1 else "between pairs"
                case["error"] = result["error"] = [
                    *case.get("error", []),
                    f"provider returned different models {reason}",
                ]
                _write(output / "runs" / f"{row['run_id']}.json", case)
            else:
                row["observation"] = observation
            print(json.dumps(result), flush=True)
        _write(output / "paired-efficacy.json", roster)
        _write(output / "summary.json", report)
        if any(case.get("cleanup_ok") is False for _, case, _, _ in completed):
            return report
    report["pass"] = all(case["covered"] for case in report["cases"])
    _write(output / "summary.json", report)
    return report

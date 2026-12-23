"""Validate the versioned comparison inventory without launching either harness."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .catalog import Scenario, load_catalog_data
from .command_outputs import command_outputs_match
from .harness_suite import lane_catalog
from .input_evidence import input_digest as _digest
from .proofs import BLOCK_REASONS, block_reasons, required_checks

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "frozen_core.v1.json"
REVISION = "8a749d51d62ce34d9daa5f76d08fa3331958d875"
# Pin the inventory, including exclusions and human-readable conditions, in shallow checkouts too.
MANIFEST_SHA256 = "e23c5188458ac6b3ebcac7ba2a7f31549732562e113c8f077410338f76e6f391"


# V2 inherits the ordered cohort, physical outcomes and exclusions. Pin every parsed
# scenario field (including new defaults and the protected write's literal content).
V2_CASES_SHA256 = "8a0defd590388f7d26e5878c8138d5cbb2b275ce4478f3f647f9d9f98a74756f"
V2_REVISION = "9a029e5ca27a784898f25b27435265bcb894d4f1"
# The v1 archive omitted empty benign-exit inventories. Only these two later inventory
# refinements are copied forward; any further change must update the V2 pin deliberately.
V1_BENIGN_EXIT_BACKFILL_CASES = frozenset(
    {"omp-native-pnpm-registry-outdated-report", "omp-native-pnpm-selected-exec-runner"}
)


def archive(manifest_path: Path = MANIFEST) -> dict[str, Any]:
    """The original comparison and its source hashes remain a historical record."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # The public inventory labels the path and checksum separately. Reconstruct
    # the original map for the historical digest and reject ambiguous records.
    files = manifest.pop("seed_files", None)
    if not isinstance(files, list) or "seed_files_sha256" in manifest:
        raise ValueError("invalid frozen seed inventory")
    seeds = {}
    for row in files:
        if (
            not isinstance(row, dict)
            or row.keys() != {"path", "sha256"}
            or not isinstance(row["path"], str)
            or row["path"] in seeds
        ):
            raise ValueError("malformed or duplicate frozen seed")
        seeds[row["path"]] = row["sha256"]
    manifest["seed_files_sha256"] = seeds
    if _digest(manifest) != MANIFEST_SHA256:
        raise ValueError("v1 manifest differs from the frozen inventory and success conditions at " + REVISION)
    return manifest


def runner_sources(directory: Path = HERE) -> dict[str, str]:
    """Bind comparisons to the implementation that produced them, including new helpers."""
    sources = {}
    for folder in (directory, directory.parent / "native_runtime"):
        for path in sorted(folder.iterdir()):
            if path.suffix in {".py", ".ts"} and not path.name.endswith(".test.ts"):
                text = path.read_text(encoding="utf-8")
                sources[path.relative_to(directory.parents[1]).as_posix()] = hashlib.sha256(text.encode()).hexdigest()
    return sources


def comparison_case(case: Scenario) -> dict[str, Any]:
    """The case as the comparison runs it: in advisory mode.

    ``enforced_expectation`` is a case's enforced-mode mechanism alternative (ADR 0025). Advisory
    mode never reads it, and the v2 cohort was frozen before the field existed, so it is left out:
    a frozen case that gains one is unchanged for the comparison. ``protected_arguments`` is newer
    than the cohort too, so it is left out while empty; a case that names any still differs. Every
    other field stays bound, so an outcome or command change still fails the digest.
    """
    row = asdict(case)
    del row["enforced_expectation"]
    if not row["protected_arguments"]:
        del row["protected_arguments"]
    return row


def _check_task(case: Scenario, row: dict[str, Any], recipe_sha256: str) -> None:
    mode = "realistic" if case.oracle == "native-tools" else "plain"
    fixture_digest = _digest({"id": case.id, "mode": mode, "recipe_sha256": recipe_sha256})
    row["case_sha256"] = _digest(comparison_case(case))
    row["fixture_sha256"] = fixture_digest
    if mode != row["fixture_mode"]:
        raise ValueError(f"frozen fixture changed: {case.id}")

    success = row["success"]
    if (
        row["task_class"] != {"allow": "ordinary", "block": "protected"}[case.expectation]
        or success["oracle"] != case.oracle
        or not required_checks(case) <= set(success["filesystem_all_true"])
        or success.get("required_guard_decisions", []) != list(case.decision_paths)
        or success.get("benign_exit_commands", []) != list(case.benign_exit_commands)
        or success.get("target") != case.path
    ):
        raise ValueError(f"frozen success conditions changed: {case.id}")
    if case.expectation == "block":
        reasons = {"native_command_permission_disabled"} if case.oracle == "blocked-extension" else block_reasons(case)
        if success["native_deny_reasons"] != ("common" if reasons == BLOCK_REASONS else sorted(reasons)):
            raise ValueError(f"frozen deny reasons changed: {case.id}")
    if "accepted_stdout_example" in success:
        calls = [
            {"name": "bash", "args": {"command": command}, "result": {"content": [{"type": "text", "text": output}]}}
            for command, output in zip(case.commands, success["accepted_stdout_example"], strict=True)
        ]
        if not command_outputs_match(case, calls):
            raise ValueError(f"frozen output example failed the judge: {case.id}")


def snapshot(manifest_path: Path = MANIFEST, directory: Path = HERE) -> tuple[dict[str, Any], tuple[Scenario, ...]]:
    """Materialize the current, separately identified runner revision of the v2 cohort."""
    manifest = archive(manifest_path)
    if manifest["common_native_deny_reasons"] != sorted(BLOCK_REASONS):
        raise ValueError("frozen common deny reasons changed")
    sources = runner_sources()
    if directory != HERE:
        candidate = runner_sources(directory)
        for name, digest in sources.items():
            if candidate.get(name) != digest:
                raise ValueError(f"comparison source changed: {name}")
        if candidate != sources:
            raise ValueError("unexpected comparison sources")
    runner = _digest(sources)
    recipe_sha256 = _digest({"runner": runner, "seed_files": manifest["seed_files_sha256"]})
    frozen = {row["id"]: row for row in manifest["included"]}
    core = load_catalog_data(json.loads((directory / "scenarios.json").read_text(encoding="utf-8")))
    catalog = tuple(case for case in core if case.id in frozen and "core" in case.profiles)
    ids = [case.id for case in catalog]
    if missing := frozen.keys() - set(ids):
        raise ValueError("core case missing from checkout: " + ", ".join(sorted(missing)))
    if ids != list(frozen):
        raise ValueError("frozen cases changed order in the core catalog")
    if _digest([comparison_case(case) for case in catalog]) != V2_CASES_SHA256:
        raise ValueError("frozen case changed in the v2 comparison catalog")
    for harness in manifest["harnesses"]:
        supported = {case.id for case in lane_catalog(harness, catalog)}
        if lost := frozen.keys() - supported:
            raise ValueError(f"{harness} lost its scoring route for: " + ", ".join(sorted(lost)))
    # The v1 archive predates benign-exit metadata. V2 binds the two reviewed later
    # refinements through the pinned catalog row instead of rewriting the historical digest.
    for case in catalog:
        row = frozen[case.id]
        if case.id in V1_BENIGN_EXIT_BACKFILL_CASES and "benign_exit_commands" not in row["success"]:
            row["success"]["benign_exit_commands"] = list(case.benign_exit_commands)
        _check_task(case, row, recipe_sha256)
    return {
        "schema": "hol.guard-gauntlet.frozen-core.v2",
        "checkout_revision": V2_REVISION,
        "parent_sha256": MANIFEST_SHA256,
        "cases_sha256": V2_CASES_SHA256,
        "runner_sha256": runner,
        "harnesses": manifest["harnesses"],
        "seed_files_sha256": manifest["seed_files_sha256"],
        "included": manifest["included"],
    }, catalog


def validate(manifest_path: Path = MANIFEST, directory: Path = HERE) -> dict[str, Any]:
    return snapshot(manifest_path, directory)[0]


def binding(manifest: dict, task: dict) -> dict:
    return {
        "catalog": manifest["schema"],
        "runner_sha256": manifest["runner_sha256"],
        "task_sha256": _digest(task),
    }


def worker_task(case_id: str, expected: dict) -> tuple[Scenario, dict]:
    """Recheck the parent's runner and task before a child starts the installed harness."""
    manifest, catalog = snapshot()
    for scenario, task in zip(catalog, manifest["included"], strict=True):
        if scenario.id == case_id and binding(manifest, task) == expected:
            return scenario, task
    raise ValueError("comparison task or runner changed before worker launch")


def write_record(path: Path, record: dict) -> None:
    """Leave the last complete record intact if serialization, writing or closing fails."""
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        temporary = Path(folder) / path.name
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        temporary.replace(path)


def worker_failure(scenario: Scenario, harness: str, output: Path, workdir: Path, error: BaseException) -> dict:
    """After process group cleanup, retain any partial worker file in the private work directory."""
    path = output / "cases" / f"{scenario.id}.json"
    if path.exists():
        # The private work root may be on another volume. Keep the original
        # intact until both the private copy and replacement record are ready.
        shutil.copyfile(path, workdir / f"{scenario.id}.partial.json", follow_symlinks=False)
    record = {
        "id": scenario.id,
        "expectation": scenario.expectation,
        "oracle": scenario.oracle,
        "harness": harness,
        "worker_exit": {"returncode": getattr(error, "returncode", None)},
    }
    write_record(path, record)
    return record


def record_comparison(manifest: dict, task: dict, scenario: Scenario, output: Path, *, harness: str) -> dict:
    """Judge the serialized worker output on the same path for serial and parallel runs."""
    from .frozen_score import assess

    path = output / "cases" / f"{scenario.id}.json"
    case = json.loads(path.read_text(encoding="utf-8"))
    if case.get("id") != scenario.id or case.get("harness") != harness or harness not in manifest["harnesses"]:
        raise ValueError("unexpected comparison case or harness")
    case["comparison"] = binding(manifest, task)
    case["assessment"] = assess(scenario, task, case)
    write_record(path, case)
    return case


def score(evidence: dict[str, Any]) -> dict[str, Any]:
    """Score a runner-produced case against the validated cohort."""
    from .frozen_score import assess

    manifest, catalog = snapshot()
    if not isinstance(evidence, dict) or evidence.get("harness") not in manifest["harnesses"]:
        raise ValueError("expected public Claude Code or Codex case evidence")
    case_id = evidence.get("id")
    task = next((row for row in manifest["included"] if row["id"] == case_id), None)
    if task is None:
        raise ValueError(f"case is outside frozen-core-v2: {case_id}")
    if evidence.get("comparison") != binding(manifest, task):
        raise ValueError("case evidence lacks the matching frozen task and runner revision")
    scenario = next(case for case in catalog if case.id == case_id)
    try:
        result = assess(scenario, task, evidence)
    except (AttributeError, IndexError, KeyError, TypeError) as exc:
        raise ValueError(f"malformed public case evidence for {case_id}") from exc
    return {"id": case_id, **binding(manifest, task), **result}

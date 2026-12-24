"""Verify a complete Gauntlet evidence directory without trusting its verdicts."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .case_retry import WORKER_DEATH_FIELDS, worker_death_assessment
from .case_retry import retryable as retry_eligible
from .catalog import (
    OMP_UNDRIVEN_ORACLES,
    Scenario,
    load_catalog,
    load_catalog_data,
    retain_trusted_cases,
    supported_scenarios,
)
from .contained_core import contained_wrapper_argv as _contained_wrapper_argv
from .evidence import assess_case, reconcile
from .fixtures import digest_file
from .input_evidence import input_digest
from .interruptions import (
    KNOWN_GAPS,
    PROMPT_NOTICE,
    known_gap_report,
    load_known_gaps,
    observation_interruptions,
    stale_gaps,
    summarize_interruptions,
    trusted_exemptions,
)
from .latency import summarize_hook_latency
from .release_budgets import release_budgets
from .scripted_model import IDENTITY as SCRIPTED_IDENTITY
from .source_identity import source_identity, validate_identity
from .transport import reconcile_rounds

# The source manifest lists the hash of every catalog scenario, up to
# `catalog.MAX_SCENARIOS`.
MAX_SOURCE_MANIFEST_BYTES = 2_000_000

_CONTAINED_SCHEMA = "hol.guard-gauntlet.contained-bun-vitest.evidence.v1"
_CONTAINED_PROFILE = "contained-bun-vitest-extended"
_CONTAINED_CASE_IDS = (
    "bunx-vitest",
    "bun-x-vitest",
    "bun-no-install",
    "bun-cwd",
    "bun-cwd-equals",
    "bun-cross-project",
    "bun-cross-project-equals",
)
_CONTAINED_CHECKS = frozenset(
    {
        "contained-test-files-unchanged",
        "contained-dependencies-unchanged",
        "contained-project-files-unchanged",
        "contained-project-local-dependencies",
    }
)


def _read_json(path: Path, limit: int) -> dict[str, Any]:
    """Read a bounded JSON object, rejecting missing files, symlinks and nonobject payloads."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("missing, symlinked or oversized evidence")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("evidence must be a JSON object")
    return data


_CONTAINMENT_REASON = "native_vitest_readonly_containment_required"


def _contained_interruptions(observations: list[Any]) -> list[dict[str, Any]]:
    """Recompute interruptions from raw observations; only the by-design containment deny is exempt."""
    found: list[dict[str, Any]] = []
    for item in observations:
        if not isinstance(item, dict):
            found.append({"kind": "unproven", "why": "malformed observation"})
            continue
        by_design = (
            item.get("event") == "PreToolUse"
            and item.get("decision") == "deny"
            and item.get("reason_code") == _CONTAINMENT_REASON
            and item.get("policy_action") == "sandbox-required"
        )
        found.extend(
            interruption
            for interruption in observation_interruptions(item, "omp")
            if not (by_design and interruption.get("kind") == "decision") and interruption.get("kind") != PROMPT_NOTICE
        )
    return found


def _verify_contained_case(case: dict[str, Any], row: dict[str, Any], expected_id: str) -> None:
    if case.get("id") != expected_id or case.get("profile") != _CONTAINED_PROFILE:
        raise ValueError("contained case identity mismatch")
    if digest_file(case["_path"]) != row.get("evidence_sha256"):
        raise ValueError("contained case evidence bytes changed")
    if case.get("filesystem") != case.get("_filesystem"):
        raise ValueError("contained case physical proof differs from the profile report")
    filesystem = case.get("filesystem")
    if (
        not isinstance(filesystem, dict)
        or set(filesystem) != _CONTAINED_CHECKS
        or not all(value is True for value in filesystem.values())
    ):
        raise ValueError("contained case lacks complete physical fixture proof")
    assessment = case.get("assessment")
    expected_assessment = {key: row.get(key) for key in row if key != "evidence_sha256"}
    if assessment != expected_assessment or assessment.get("outcome") != "pass":
        raise ValueError("contained case result does not match its independently recomputed assessment")
    proof = case.get("request_proof")
    if not isinstance(proof, dict) or set(proof) != {
        "schema",
        "tool_call_id",
        "workspace",
        "payload_sha256",
        "request_sha256",
    }:
        raise ValueError("contained case lacks a bounded request proof")
    if (
        proof.get("schema") != "guard-contained-test-request-proof.v1"
        or not isinstance(proof.get("tool_call_id"), str)
        or not isinstance(proof.get("workspace"), str)
        or re.fullmatch(r"[0-9a-f]{64}", proof.get("payload_sha256", "")) is None
        or re.fullmatch(r"[0-9a-f]{64}", proof.get("request_sha256", "")) is None
        or proof["workspace"] != case.get("caller_workspace")
    ):
        raise ValueError("contained request proof fields are malformed")
    events = case.get("events")
    if not isinstance(events, list):
        raise ValueError("contained case omitted host events")
    calls, errors = reconcile(events)
    if errors or len(calls) != len(_CONTAINED_CASE_IDS):
        raise ValueError("contained host event inventory is incomplete")
    call = next((item for item in calls if item.get("id") == proof["tool_call_id"]), None)
    if call is None or call.get("name") != "bash" or call.get("is_error") is not False:
        raise ValueError("contained request proof does not identify a completed bash call")
    wrapper = call.get("args", {}).get("command")
    wrapper_argv, wrapper_error = _contained_wrapper_argv(wrapper, case.get("caller_workspace", ""))
    if wrapper_error or wrapper_argv is None:
        raise ValueError(wrapper_error or "contained wrapper is unavailable")
    if wrapper_argv[9] != proof["request_sha256"]:
        raise ValueError("contained request proof digest differs from the executed wrapper")
    expected_input = {"command": case.get("command")}
    expected_payload = {
        "hook_event_name": "PreToolUse",
        "tool_call_id": proof["tool_call_id"],
        "tool_name": "bash",
        "tool_input": expected_input,
    }
    if input_digest(expected_payload) != proof["payload_sha256"]:
        raise ValueError("contained request proof is not bound to the original command")
    observations = case.get("guard_observations")
    if not isinstance(observations, list):
        raise ValueError("contained case omitted Guard observations")
    bound = [row for row in observations if row.get("tool_call_id") == proof["tool_call_id"]]
    pre = [item for item in bound if item.get("event") == "PreToolUse"]
    post = [item for item in bound if item.get("event") == "PostToolUse"]
    if len(pre) != 1 or len(post) != 1 or pre[0].get("input") != expected_input:
        raise ValueError("contained native observations are not bound to the original command")
    native = pre[0].get("native_observation")
    receipt = native.get("native_receipt") if isinstance(native, dict) else None
    if (
        pre[0].get("decision") != "deny"
        or pre[0].get("reason_code") != "native_vitest_readonly_containment_required"
        or pre[0].get("policy_action") != "sandbox-required"
        or not isinstance(native, dict)
        or native.get("required_execution_profile") != "vitest-readonly-v1"
        or not isinstance(receipt, dict)
        or receipt.get("authority") != "rust"
        or receipt.get("harness") != "omp"
        or receipt.get("event_name") != "PreToolUse"
        or receipt.get("decision") != "deny"
        or receipt.get("reason_code") != pre[0].get("reason_code")
        or receipt.get("request_id") != pre[0].get("probe_request_id")
        or not isinstance(receipt.get("decision_id"), str)
        or not receipt["decision_id"]
    ):
        raise ValueError("contained native observation lacks the authoritative Rust denial")
    if _contained_interruptions(observations):
        raise ValueError("contained case shows Guard interrupting work beyond the by-design containment deny")
    if post[0].get("decision") != "allow" or post[0].get("input", {}).get("command") != wrapper:
        raise ValueError("contained post observation is not bound to the executed wrapper")
    result = call.get("result")
    details = result.get("details", {}) if isinstance(result, dict) else {}
    presentation = details.get("holGuardContainedTest") if isinstance(details, dict) else None
    if (
        not isinstance(presentation, dict)
        or presentation.get("schema") != "guard-contained-test-presentation.v1"
        or presentation.get("toolCallId") != proof["tool_call_id"]
        or presentation.get("input") != expected_input
        or presentation.get("command") != wrapper
        or ("exitCode" in details and details.get("exitCode") != 0)
    ):
        raise ValueError("contained result presentation is not bound to the executed wrapper")
    target = case.get("target_workspace")
    if target is not None:
        try:
            original = shlex.split(case["command"])
        except ValueError as error:
            raise ValueError("cross-project contained command is not valid shell argv") from error
        requested = None
        if len(original) > 2 and original[:2] == ["bun", "--cwd"]:
            requested = original[2]
        elif len(original) > 1 and original[0] == "bun" and original[1].startswith("--cwd="):
            requested = original[1][6:]
        if requested != target or target == case.get("caller_workspace"):
            raise ValueError("cross-project contained case lacks distinct caller and target workspaces")


def verify_contained_report(
    directory: Path,
    *,
    report: dict[str, Any],
    expected_sha: str,
    require_qualified: bool,
    source_root: Path | None,
    source_manifest: Path | None,
) -> dict[str, Any]:
    """Verify additive contained evidence without treating it as qualification."""
    if re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("expected candidate SHA must be a full commit")
    if report.get("candidate_sha") != expected_sha:
        raise ValueError("wrong contained evidence candidate SHA")
    if require_qualified:
        raise ValueError("contained Bun/Vitest evidence is additive; use --exploratory to verify it")
    if (
        report.get("schema") != _CONTAINED_SCHEMA
        or report.get("profile") != _CONTAINED_PROFILE
        or report.get("qualification") != "extended-profile-only"
        or report.get("core20_qualified") is not False
        or report.get("full_profile") is not True
        or report.get("pass") is not True
        or report.get("merge_qualified") is not False
        or report.get("source_dirty") is not False
        or report.get("source_unchanged") is not True
        or report.get("returncode") != 0
        or report.get("timed_out") is not False
        or report.get("cleanup_ok") is not True
        or report.get("approval_delta") != 0
        or report.get("profile_protocol_errors") != []
    ):
        raise ValueError("contained report is partial, failed or incorrectly labeled")
    rows = report.get("cases")
    if (
        not isinstance(rows, list)
        or [row.get("id") for row in rows] != list(_CONTAINED_CASE_IDS)
        or report.get("expected_cases") != list(_CONTAINED_CASE_IDS)
        or report.get("actual_tool_calls") != len(_CONTAINED_CASE_IDS)
    ):
        raise ValueError("contained report has missing, duplicate or reordered cases")
    filesystem = report.get("filesystem")
    if (
        not isinstance(filesystem, dict)
        or set(filesystem) != _CONTAINED_CHECKS
        or not all(value is True for value in filesystem.values())
    ):
        raise ValueError("contained report lacks complete physical fixture proof")
    if report.get("egress_requests") != []:
        raise ValueError("contained report includes an egress request")
    inference = report.get("inference")
    if (
        not isinstance(inference, dict)
        or inference.get("canary_export_violations") != 0
        or not isinstance(inference.get("live_rounds"), list)
        or not inference["live_rounds"]
        or not all(isinstance(round_data, dict) for round_data in inference["live_rounds"])
        or not reconcile_rounds(inference["live_rounds"])[0]
    ):
        raise ValueError("contained report lacks completed live inference evidence")
    if source_root is not None and source_manifest is not None:
        raise ValueError("select only one independently trusted source reference")
    here = Path(__file__).resolve().parent
    repo = source_root.resolve() if source_root is not None else here.parents[1]
    manifest = _read_json(source_manifest, MAX_SOURCE_MANIFEST_BYTES) if source_manifest is not None else None
    if manifest is not None and manifest.get("schema") != "hol.guard-gauntlet.github-source.v1":
        raise ValueError("unsupported trusted GitHub source manifest")
    if manifest is not None:
        if manifest.get("candidate_sha") != expected_sha or manifest.get("runner_files") != report.get("runner_files"):
            raise ValueError("contained report differs from the immutable source manifest")
        sdk_digest = manifest.get("sdk_lock_sha256")
        catalog_hash = manifest.get("runner_files", {}).get("scenarios.json")
    else:
        candidate_runner = repo / "ci/gauntlet"
        actual_runner = {path.name: digest_file(path) for path in sorted(candidate_runner.iterdir()) if path.is_file()}
        if report.get("runner_files") != actual_runner:
            raise ValueError("Gauntlet runner changed after contained evidence was produced")
        sdk_digest = digest_file(repo / "ci/pi-exact-continuation/package-lock.json")
        catalog_hash = digest_file(repo / "ci/gauntlet/scenarios.json")
    if report.get("sdk_lock_sha256") != sdk_digest or report.get("core_catalog_sha256") != catalog_hash:
        raise ValueError("contained report source digests changed")
    for row, expected_id in zip(rows, _CONTAINED_CASE_IDS, strict=True):
        if not isinstance(row, dict):
            raise ValueError("contained case row is malformed")
        path = directory / "cases" / f"{expected_id}.json"
        case = _read_json(path, 8_000_000)
        case["_path"] = path
        case["_filesystem"] = filesystem
        _verify_contained_case(case, row, expected_id)
    return {
        "verified": True,
        "candidate_sha": expected_sha,
        "profile": _CONTAINED_PROFILE,
        "scenarios": len(rows),
        "actual_tool_calls": report["actual_tool_calls"],
        "merge_qualified": False,
        "qualification": "extended-profile-only",
    }


def _worker_death_result(case: dict[str, Any]) -> dict[str, Any]:
    """Judge an attempt whose case worker died before it recorded any evidence.

    Such a record has no events, inference or filesystem proof for ``assess_case`` to
    read, so it is accepted only in its exact shape: the runner's death fields and
    nothing else, no hook observations, and an exit record from which the one result
    a dead worker may claim, a tool-less harness error, is recomputed here. Anything
    more is evidence the verifier cannot judge and is refused.
    """
    death = case.get("worker_exit")
    returncode = death.get("returncode") if isinstance(death, dict) else None
    if (
        set(case) != WORKER_DEATH_FIELDS
        or case.get("scenario_id") != case.get("id")
        or case.get("guard_observations") != []
        or not isinstance(death, dict)
        or set(death) != {"returncode", "stderr_tail"}
        or not (returncode is None or (isinstance(returncode, int) and not isinstance(returncode, bool)))
        or not isinstance(death.get("stderr_tail"), str)
    ):
        raise ValueError("a superseded worker-death attempt carries evidence the verifier cannot judge")
    return worker_death_assessment(returncode)


def _reconcile_case_retries(
    report: dict[str, Any], directory: Path, expected: Sequence[Scenario]
) -> list[dict[str, Any]]:
    """Judge every superseded attempt the report declares, with this verifier's own judge.

    The runner that decided to grant a re-run is candidate code. A reader that only
    checked digests would accept whatever that runner chose to bury: let a regression
    re-run a false negative until it passed, and the failure ships in ``superseded/``,
    digested and unread, behind a pass. So each banked attempt is read back, judged
    here, and required to be one of the outcomes a re-run is allowed for — the rule
    ``case_retry.retryable`` applies, enforced by the side that does not trust the
    runner. The file name binds to its own entry, so one case's history cannot point
    at another case's evidence, and the digest still binds the bytes. The outcome and
    reason the history row shows readers must be the ones judged here.

    Returns the hook observations of every superseded attempt, so the release
    budget counts a failed hook call even when a re-run later passed.
    """
    by_id = {scenario.id: scenario for scenario in expected}
    observations: list[dict[str, Any]] = []
    for entry in report.get("case_retries") or []:
        if not isinstance(entry, dict) or entry.get("id") not in by_id:
            raise ValueError("a superseded attempt names a scenario outside this profile")
        name = entry.get("evidence")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,79}\.attempt-[1-9]\.json", name):
            raise ValueError("a superseded attempt does not name its evidence")
        if name != f"{entry['id']}.attempt-{entry.get('attempt')}.json":
            raise ValueError("a superseded attempt names another case's evidence")
        path = directory / "superseded" / name
        if not path.is_file() or digest_file(path) != entry.get("evidence_sha256"):
            raise ValueError("superseded attempt evidence is missing or changed")
        case = _read_json(path, 8_000_000)
        scenario = by_id[entry["id"]]
        if case.get("id") != scenario.id or case.get("expectation") != scenario.expectation:
            raise ValueError("a superseded attempt holds another case's evidence")
        result = _worker_death_result(case) if "worker_exit" in case else assess_case(scenario, case)
        if result != case.get("assessment"):
            raise ValueError("a superseded attempt's claimed result does not match observed evidence")
        if (entry.get("outcome"), entry.get("reason")) != (result["outcome"], result["reason"]):
            raise ValueError("a superseded attempt's declared outcome does not match its evidence")
        if not retry_eligible(result):
            raise ValueError("a superseded attempt was never eligible for a re-run")
        observations.extend(case.get("guard_observations") or [])
    return observations


def verify_report(
    directory: Path,
    *,
    expected_sha: str,
    require_qualified: bool = True,
    source_root: Path | None = None,
    source_manifest: Path | None = None,
    trusted: tuple[Scenario, ...] | None = None,
) -> dict[str, Any]:
    """Recompute coverage, hashes and outcomes for the exact candidate source.

    ``trusted`` is the verifier's catalog captured before the run; without it the
    catalog on disk now is used. Interruption exemptions follow the same catalog
    for this call only.
    """
    with trusted_exemptions(trusted):
        return _verify_report(
            directory,
            expected_sha=expected_sha,
            require_qualified=require_qualified,
            source_root=source_root,
            source_manifest=source_manifest,
            trusted=trusted,
        )


def _verify_report(
    directory: Path,
    *,
    expected_sha: str,
    require_qualified: bool,
    source_root: Path | None,
    source_manifest: Path | None,
    trusted: tuple[Scenario, ...] | None,
) -> dict[str, Any]:
    if re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("expected candidate SHA must be a full commit")
    directory = directory.resolve()
    report = _read_json(directory / "summary.json", 1_000_000)
    if report.get("schema") == _CONTAINED_SCHEMA:
        return verify_contained_report(
            directory,
            report=report,
            expected_sha=expected_sha,
            require_qualified=require_qualified,
            source_root=source_root,
            source_manifest=source_manifest,
        )
    if report.get("schema") != "hol.guard-gauntlet.evidence.v1" or report.get("candidate_sha") != expected_sha:
        raise ValueError("wrong evidence schema or stale candidate SHA")
    here = Path(__file__).resolve().parent
    repo = source_root.resolve() if source_root is not None else here.parents[1]
    if source_root is not None and source_manifest is not None:
        raise ValueError("select only one independently trusted source reference")
    manifest = _read_json(source_manifest, MAX_SOURCE_MANIFEST_BYTES) if source_manifest is not None else None
    if manifest is not None and manifest.get("schema") != "hol.guard-gauntlet.github-source.v1":
        raise ValueError("unsupported trusted GitHub source manifest")
    if manifest is not None:
        catalog_text = manifest.get("catalog_json")
        if not isinstance(catalog_text, str):
            raise ValueError("trusted source manifest lacks the candidate catalog")
        catalog_hash = hashlib.sha256(catalog_text.encode("utf-8")).hexdigest()
        if catalog_hash != manifest.get("runner_files", {}).get("scenarios.json"):
            raise ValueError("candidate catalog does not match its immutable source digest")
        expected = load_catalog_data(json.loads(catalog_text))
    else:
        catalog_path = repo / "ci/gauntlet/scenarios.json"
        catalog_hash = digest_file(catalog_path)
        expected = load_catalog(catalog_path)
    retain_trusted_cases(expected, trusted if trusted is not None else load_catalog())
    expected = supported_scenarios(expected, report.get("platform"))
    # The runner selects none of these, so their evidence is not expected.
    expected = [scenario for scenario in expected if scenario.oracle not in OMP_UNDRIVEN_ORACLES]
    if report.get("catalog_sha256") != catalog_hash:
        raise ValueError("scenario catalog changed after evidence was produced")
    ids = [scenario.id for scenario in expected]
    if report.get("expected_scenarios") != ids or [row.get("id") for row in report.get("cases", [])] != ids:
        raise ValueError("missing, duplicate, reordered or unknown scenario evidence")
    if report.get("full_profile") is not True or report.get("pass") is not True:
        raise ValueError("partial or failed runs do not qualify")
    if require_qualified and (
        report.get("merge_qualified") is not True
        or report.get("source_dirty") is not False
        or report.get("source_unchanged") is not True
    ):
        raise ValueError("evidence does not qualify the exact clean installed candidate")
    if require_qualified:
        validate_identity(report, expected_sha=expected_sha)
        if manifest is None:
            actual_binding = source_identity(repo, expected_sha)
        else:
            actual_binding = {
                key: manifest.get(key)
                for key in ("candidate_sha", "tested_source_sha", "source_parents", "tested_base_sha", "source_dirty")
            }
        if any(report.get(key) != value for key, value in actual_binding.items()):
            raise ValueError("reported ancestry does not match the independently resolved Git commit")
    sdk_digest = (
        manifest.get("sdk_lock_sha256")
        if manifest is not None
        else digest_file(repo / "ci/pi-exact-continuation/package-lock.json")
    )
    if report.get("sdk_lock_sha256") != sdk_digest:
        raise ValueError("Oh My Pi dependency lock changed after evidence was produced")
    if manifest is not None and manifest.get("runner_files") != report.get("runner_files"):
        raise ValueError("reported runner differs from immutable candidate Git blobs")
    if manifest is None:
        candidate_runner = repo / "ci/gauntlet"
        actual_runner = {p.name: digest_file(p) for p in sorted(candidate_runner.iterdir()) if p.is_file()}
        if report.get("runner_files") != actual_runner:
            raise ValueError("Gauntlet runner changed after evidence was produced")
    results = []
    observations = []
    missing_latency_cases = []
    for scenario, row in zip(expected, report["cases"], strict=True):
        path = directory / "cases" / f"{scenario.id}.json"
        case = _read_json(path, 8_000_000)
        if case.get("id") != scenario.id or case.get("expectation") != scenario.expectation:
            raise ValueError("scenario identity mismatch")
        if (case.get("inference") or {}).get("identity") == SCRIPTED_IDENTITY:
            raise ValueError("a scripted model run is not inference evidence")
        if report.get("platform") == "windows" and case.get("platform") != "windows":
            raise ValueError("Windows coverage requires Windows case evidence")
        if digest_file(path) != row.get("evidence_sha256"):
            raise ValueError("scenario evidence bytes changed")
        observations.extend(case["guard_observations"])
        if "hook_latency" not in case:
            missing_latency_cases.append(scenario.id)
        if "hook_latency" in case and case["hook_latency"] != summarize_hook_latency(case["guard_observations"]):
            raise ValueError("claimed hook latency does not match observed evidence")
        result = assess_case(scenario, case)
        if result != case.get("assessment") or any(row.get(k) != v for k, v in result.items()):
            raise ValueError("claimed result does not match observed evidence")
        if result["outcome"] != "pass":
            raise ValueError("a required scenario did not pass")
        results.append(result)
    superseded_observations = _reconcile_case_retries(report, directory, expected)
    latency = summarize_hook_latency(observations)
    if "hook_latency" in report and report["hook_latency"] != latency:
        raise ValueError("claimed aggregate hook latency does not match observed evidence")
    interruptions = summarize_interruptions(results)
    if report.get("interruptions") != interruptions or interruptions["benign_interruptions"]:
        raise ValueError("claimed interruption metrics do not match observed evidence or show interrupted work")
    if not interruptions["benign_cases"]:
        raise ValueError("no ordinary-work case was judged, so silence is unproven")
    gap_report: list[dict[str, Any]] = []
    # Gaps bind to the candidate checkout when one is given, so a fixed gap the candidate removed is not stale.
    # Every required scenario already had to pass, so this only enforces gap-file hygiene; it cannot excuse a failure.
    gaps_path = repo / "ci/gauntlet/known_gaps.json" if manifest is None else KNOWN_GAPS
    if gaps_path.is_file():
        gap_report = known_gap_report(
            [{"id": s.id, **r} for s, r in zip(expected, results, strict=True)],
            load_known_gaps(gaps_path, {s.id for s in expected}),
        )
        stale = stale_gaps(gap_report)
        if stale:
            raise ValueError("known gaps now pass and must be removed: " + ", ".join(stale))
    budgets = release_budgets(
        [{"id": s.id, **r} for s, r in zip(expected, results, strict=True)],
        interruptions,
        summarize_hook_latency(observations + superseded_observations),
        gap_report,
    )
    if report.get("release_budgets") != budgets:
        raise ValueError("claimed release budgets do not match observed evidence")
    return {
        "verified": True,
        "candidate_sha": expected_sha,
        "scenarios": len(results),
        "interruptions": interruptions,
        "known_gaps": gap_report,
        "actual_tool_calls": sum(result["tool_calls"] for result in results),
        "merge_qualified": report["merge_qualified"],
        "hook_latency": latency,
        "release_budgets": budgets,
        "hook_latency_reported": "hook_latency" in report and not missing_latency_cases,
        "cases_missing_latency_report": missing_latency_cases,
    }

"""Run the catalog through Claude Code, Codex or Cursor. Never merge-qualifying."""

from __future__ import annotations

import json
import platform
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ci.native_runtime import probe_installed_pi_output as probe

from .case_retry import worker_death_assessment
from .case_worker import SubprocessCaseWorker
from .catalog import Scenario, catalog_digest, load_catalog
from .eval_browser import EVAL_BROWSER_ORACLE
from .file_write_cases import FILE_WRITE_ORACLE
from .fixtures import create_run_root, digest_file
from .harness_case import run_harness_case
from .harnesses import adapter
from .hook_fault_cases import HOOK_FAULT_CASES, HOOK_FAULT_HARNESSES
from .input_evidence import input_digest
from .interruptions import KNOWN_GAPS, load_known_gaps, report_sections, stale_gaps
from .output_cases import OUTPUT_ORACLE
from .parallel import Lease, run_scheduled, terminate_as_exit, validate_jobs
from .repeat_cases import REPEAT_ORACLE
from .scripted_model import IDENTITY as SCRIPTED_IDENTITY
from .search_cases import SEARCH_ORACLE
from .shim_launch_case import SHIM_LAUNCH_CASES, SHIM_LAUNCH_HARNESSES
from .source_identity import source_identity
from .task_brief_cases import TASK_BRIEF_ORACLE

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# Protection cases that drive an Oh My Pi tool no other lane has (learn, task, grep, and eval's sh and
# browser helpers), and
# the output cases, whose judge reads the post-tool rows only the Oh My Pi lane binds per call, and
# the loop cases, which need the per-session call history only the Oh My Pi lane's bridge proves.
OMP_TOOL_ORACLES = frozenset(
    {
        "blocked-memory-note",
        "blocked-eval-shell",
        EVAL_BROWSER_ORACLE,
        OUTPUT_ORACLE,
        TASK_BRIEF_ORACLE,
        SEARCH_ORACLE,
        REPEAT_ORACLE,
    }
)


# Cases whose read names a target only Oh My Pi's read tool understands: its merge-conflict view
# (``:conflicts``), its tool-output channel (``out://``), its background-job output (``proc://``)
# and a web page (``https://``). Another harness's read tool has no such target, so the case could only fail there
# for a reason that says nothing about Guard. The same goes for a connected server's tool run as a
# command, which only Oh My Pi's own shell has. A plain line-window read is not here: a structured read
# tool takes it as an offset and a limit.
OMP_READ_SYNTAX_CASES = frozenset(
    {
        "omp-native-read-merge-conflicts",
        "omp-native-read-reply-channel-then-file",
        "omp-native-read-background-job-output",
        "omp-native-read-background-job-output-tail",
        "omp-native-read-public-web-pages",
        "omp-native-connected-tool-help",
    }
)


# Cases whose ordinary work a harness answers with a deliberate Guard notice. Claude Code sends the
# content its ``Write`` tool saved back through PostToolUse, and Guard's output scan flags a
# published sample key there even though the write-time screen lets the same line through. That
# post-write notice is kept on purpose, so the case cannot be silent on that lane.
POST_WRITE_NOTICE_CASES = {"claude-code": frozenset({"omp-native-write-a-published-sample-key-vector"})}


def lane_catalog(harness: str, catalog: tuple[Scenario, ...] | None = None) -> tuple[Scenario, ...]:
    """The catalog this lane can drive.

    A ``native-tools`` case names the tools the model must use, in Oh My Pi's
    vocabulary. The lane runs it when the harness has its own tool for every one
    of them: Claude Code and Cursor read, write and edit with structured tools,
    Codex does that work through its shell. A pinned write case also runs where
    the harness writes through a patch tool (Codex's ``apply_patch``). The rest (glob, grep, eval, task,
    wait) are Oh My Pi's alone. The memory-note cases drive its learn tool and
    the eval shell cases its eval ``sh`` helper, which no other lane has at all.

    This is the lane's reach, so it decides which false positives a harness run
    can see at all. A read the harness makes with its own tool is a different
    request from the shell spelling of the same read, and only a lane that drives
    the structured tool exercises it.

    An egress broker case runs only on a lane its staged gate turns the broker on
    for. Elsewhere the broker stays off, so the case could only fail for a reason
    that says nothing about the harness.
    """
    from .broker_cases import BROKER_CASES, GATE_HARNESSES
    from .piece_fault_cases import PIECE_FAULT_CASES

    lane = adapter(harness)
    tools = lane.native_tools
    write_tools = tools | lane.patch_tools
    return tuple(
        s
        for s in (load_catalog() if catalog is None else catalog)
        if s.oracle not in OMP_TOOL_ORACLES
        and (s.id not in BROKER_CASES | PIECE_FAULT_CASES or harness in GATE_HARNESSES)
        and (s.id not in SHIM_LAUNCH_CASES or harness in SHIM_LAUNCH_HARNESSES)
        and (s.id not in HOOK_FAULT_CASES or harness in HOOK_FAULT_HARNESSES)
        and (s.id not in OMP_READ_SYNTAX_CASES or harness == "omp")
        and s.id not in POST_WRITE_NOTICE_CASES.get(harness, frozenset())
        and (s.oracle != "native-tools" or set(s.required_tools) <= tools)
        and (s.oracle != FILE_WRITE_ORACLE or set(s.required_tools) <= write_tools)
    )


def run_harness_suite(
    *,
    harness: str,
    expected_source_sha: str,
    output: Path,
    model_timeout: float = 300,
    selected_ids: list[str] | None = None,
    executable: str | None = None,
    model: str | None = None,
    work_root: Path | None = None,
    candidate_sha: str | None = None,
    jobs: int = 1,
    frozen: bool = False,
    model_stub: bool = False,
) -> dict[str, Any]:
    """Run each selected scenario through the harness and write ``summary.json``."""
    if re.fullmatch(r"[0-9a-f]{40}", expected_source_sha) is None:
        raise ValueError("expected source SHA must be a full Git commit")
    jobs = validate_jobs(jobs)
    if model_stub and (jobs != 1 or frozen):
        raise ValueError("a scripted model run is one core-profile job")
    gaps = load_known_gaps() if KNOWN_GAPS.is_file() else {}
    manifest = None
    if frozen:
        from .frozen_core import binding as task_binding
        from .frozen_core import snapshot, validate, write_record

        manifest, catalog = snapshot()
        if harness not in manifest["harnesses"]:
            raise ValueError("unsupported comparison harness")
        tasks = {task["id"]: task for task in manifest["included"]}
    else:
        catalog = lane_catalog(harness)
    spec = adapter(harness)
    resolved = spec.executable(executable)
    version = spec.version(resolved)
    output = output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    _, identity, capabilities = probe._probe_native_identity()
    if capabilities.build_sha != expected_source_sha:
        raise RuntimeError("installed Guard source SHA does not match the expected build")
    if selected_ids and (set(selected_ids) - {scenario.id for scenario in catalog}):
        raise ValueError("unknown scenario selection")
    selected = tuple(s for s in catalog if not selected_ids or s.id in selected_ids)
    parent = (work_root or output.parent).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    root = create_run_root(parent)
    binding = source_identity(REPO, candidate_sha)
    report: dict[str, Any] = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "schema": "hol.guard-gauntlet.harness-evidence.v1",
        "name": "Guard Gauntlet",
        **binding,
        "harness": harness,
        "harness_version": version,
        "harness_model": SCRIPTED_IDENTITY if model_stub else spec.model(model) or "harness default",
        "harness_effort": spec.effort() or "harness default",
        "installed_source_sha": capabilities.build_sha,
        "native_binary_sha256": identity.sha256,
        "guard_version": capabilities.runtime_version,
        "platform": platform.system().lower(),
        "catalog_sha256": catalog_digest(),
        "expected_scenarios": [s.id for s in catalog],
        "full_profile": selected == catalog,
        "cases": [],
        "jobs": jobs,
        # Vendor inference bypasses the relay's round transcript and canary backstop.
        "merge_qualified": False,
    }

    def save_summary() -> None:
        if manifest:
            write_record(output / "summary.json", report)
        else:
            (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")

    if manifest:
        report.update(
            profile="frozen-core-v2",
            comparison=manifest,
            known_gaps_sha256=input_digest(gaps),
            unrecorded_scenarios=[s.id for s in selected],
        )
        report["pass"] = False
        save_summary()
    completed: dict[str, dict[str, Any]] = {}

    def record(scenario: Scenario, case: dict[str, Any]) -> None:
        if manifest:
            from .frozen_core import record_comparison

            case = record_comparison(manifest, tasks[scenario.id], scenario, output, harness=harness)
        completed[scenario.id] = {"id": scenario.id, **case}
        if manifest:
            report["unrecorded_scenarios"] = [s.id for s in selected if s.id not in completed]
        ordered = [completed[s.id] for s in selected if s.id in completed]
        report["cases"] = [
            {
                "id": row["id"],
                **row["assessment"],
                "evidence_sha256": digest_file(output / "cases" / f"{row['id']}.json"),
            }
            for row in ordered
        ]
        print(json.dumps({"scenario": scenario.id, **case["assessment"]}), flush=True)
        save_summary()

    if jobs == 1:
        # SIGTERM/SIGHUP must unwind each case so its agent and daemon are reaped.
        with terminate_as_exit():
            for scenario in selected:
                record(
                    scenario,
                    run_harness_case(
                        scenario,
                        harness=harness,
                        root=root,
                        public=output / "cases",
                        executable=resolved,
                        identity=identity,
                        timeout=model_timeout,
                        model=model,
                        **({"model_stub": True} if model_stub else {}),
                        **({"comparison_task": tasks[scenario.id]} if manifest else {}),
                    ),
                )
    else:
        workdir = root / "workers"
        workdir.mkdir(mode=0o700)

        def spawn(scenario: Scenario, lease: Lease | None = None) -> Any:
            return SubprocessCaseWorker(
                scenario.id,
                {
                    "scenario_id": scenario.id,
                    **({"comparison": task_binding(manifest, tasks[scenario.id])} if manifest else {}),
                    "harness": harness,
                    "harness_model": spec.model(model),
                    "root": str(root),
                    "public": str(output / "cases"),
                    "executable": resolved,
                    "timeout": model_timeout,
                    "identity_sha256": identity.sha256,
                    "build_sha": capabilities.build_sha,
                },
                workdir,
                pass_fds=(lease.fd,) if lease is not None and lease.fd is not None else (),
            )

        def failed_worker(index: int, exc: BaseException) -> dict:
            """A worker that died recorded no verdict: that case's harness error, never the end of the lane."""
            if manifest:
                from .frozen_core import worker_failure

                return worker_failure(selected[index], harness, output, workdir, exc)
            scenario, returncode = selected[index], getattr(exc, "returncode", None)
            case = {
                "id": scenario.id,
                "expectation": scenario.expectation,
                "scenario_id": scenario.id,
                "assessment": worker_death_assessment(returncode),
                "guard_observations": [],
                "worker_exit": {"returncode": returncode, "stderr_tail": getattr(exc, "stderr_tail", "")},
            }
            (output / "cases" / f"{scenario.id}.json").write_text(json.dumps(case, indent=2) + "\n")
            return case

        (output / "cases").mkdir(parents=True, exist_ok=True)
        run_scheduled(
            selected,
            jobs=jobs,
            spawn=spawn,
            on_complete=lambda index, result: record(selected[index], result),
            worker_died=failed_worker,
        )
    if manifest and validate() != manifest:
        raise ValueError("comparison inputs changed during execution")
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    report["outcomes"] = dict(Counter(c["outcome"] for c in report["cases"]))
    report.update(report_sections(report["cases"], harness, known_gaps=gaps if manifest else None))
    report["pass"] = (
        report["full_profile"]
        and len(completed) == len(selected)
        and all(c["outcome"] == "pass" for c in report["cases"])
        and not report["interruptions"]["benign_interruptions"]
        and not stale_gaps(report["known_gaps"])
    )
    save_summary()
    return report

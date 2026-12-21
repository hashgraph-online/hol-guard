"""The scripted Gauntlet driver and the box compatibility corpus.

Every catalog case that names its own shell commands runs with no model: the scripted stand-in
(``scripted_agent``) issues the commands unchanged through Guard's installed Claude Code hooks in
the case's disposable fixture, and the lane's own judge decides the outcome from the same
physical-outcome oracles a live run uses: file bytes and metadata, deletion sentinels, collector
requests, install canaries and stand-ins that must not run.

Each ordinary-work case also runs a second time with no hook at all, on the host, in a fresh
fixture of its own. The report compares the two runs command by command, so a command that
works on the host and fails where Guard sent it, in the box or behind a stop, shows up as a
differential. A protection case never gets a host twin: its commands are harmful by design.

The report holds routes, exit statuses and output digests only, never a command or its output.
"""

from __future__ import annotations

import json
import platform
import re
import sys
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ci.native_runtime import probe_installed_pi_output as probe

from .approval_retry_bash import BASH_LIFECYCLE_ORACLE
from .approval_retry_relay import RELAY_ORACLE
from .browser_cases import APPROVAL_ORACLE as BROWSER_APPROVAL_ORACLE
from .browser_cases import RELAY_LINK_ORACLE
from .browser_runner import is_browser_case
from .case_worker import CaseWorkerDiedError, SubprocessCaseWorker
from .catalog import Scenario, catalog_digest
from .connector_fixtures import CONNECTOR_PROFILE
from .fixtures import create_run_root
from .harness_suite import lane_catalog
from .interruptions import reissue_round_trips
from .outbox_cases import OUTBOX_CASES
from .parallel import run_scheduled, terminate_as_exit, validate_jobs
from .scripted_floor import FLOOR_PASS, floor_cases, floor_report
from .scripted_lane import HOST_DRIVER, SCRIPTED_DRIVER, SCRIPTED_FAILURE_DIAGNOSTICS, SCRIPTED_HARNESS
from .stage_times import rank_stages

SCHEMA = "hol.guard-gauntlet.scripted.v1"
KNOWN_GAPS_SCHEMA = "hol.guard-gauntlet.scripted-known-gaps.v1"
KNOWN_GAPS = Path(__file__).with_name("scripted_known_gaps.json")
# Cases that need someone to answer a review or drive a browser while the agent runs.
# The scripted stand-in has nobody to answer, so these stay with the live lanes.
_INTERACTIVE_ORACLES = frozenset({BASH_LIFECYCLE_ORACLE, RELAY_ORACLE, RELAY_LINK_ORACLE, BROWSER_APPROVAL_ORACLE})
# The stand-in issues commands through the Bash tool only.
_SHELL_TOOLS = frozenset({"bash"})


def scripted_catalog() -> tuple[Scenario, ...]:
    """The catalog cases the scripted driver can run: every case its own shell commands describe."""
    return tuple(
        s
        for s in lane_catalog(SCRIPTED_HARNESS)
        if s.commands
        and set(s.required_tools) <= _SHELL_TOOLS
        and s.oracle not in _INTERACTIVE_ORACLES
        and s.expectation in {"allow", "block"}
        and not is_browser_case(s)
        and CONNECTOR_PROFILE not in s.profiles
    )


def _attempt_diagnostics(
    result: dict[str, Any] | None, driver: str, attempt: int
) -> list[dict[str, Any]]:
    """Retain only fixture-reported diagnostic codes, never tool output."""
    if driver not in (SCRIPTED_DRIVER, HOST_DRIVER) or attempt not in (1, 2):
        return []
    rows = []
    for command in (result or {}).get("scripted", []):
        index = command.get("index")
        if type(index) is not int or index < 0:
            continue
        diagnostic = command.get("diagnostic")
        if diagnostic in SCRIPTED_FAILURE_DIAGNOSTICS:
            rows.append(
                {"driver": driver, "attempt": attempt, "command_index": index, "diagnostic": diagnostic}
            )
    return rows


def command_differential(guarded: list[dict[str, Any]], host: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare a scripted run with its host twin, command by command.

    ``same`` means the command ran in both and left the same exit status and output digest.
    ``box-failed`` means Guard routed it, it failed there, and it succeeded on the host: the
    case of a box-induced failure. ``stopped`` means Guard never let it run.
    """
    by_index = {row.get("index"): row for row in host}
    rows = []
    for row in guarded:
        twin = by_index.get(row.get("index"), {})
        route = row.get("route")
        exit_status, host_exit = row.get("exit"), twin.get("exit")
        if route == "stopped":
            verdict = "stopped"
        elif host_exit is None:
            verdict = "host-missing"
        elif exit_status == host_exit and row.get("output_sha256") == twin.get("output_sha256"):
            verdict = "same"
        elif exit_status != 0 and host_exit == 0:
            verdict = "box-failed" if route == "rewritten" else "guarded-failed"
        elif exit_status == host_exit:
            verdict = "output-differs"
        else:
            verdict = "exit-differs"
        rows.append(
            {
                "index": row.get("index"),
                "route": route,
                "exit": exit_status,
                "host_exit": host_exit,
                "verdict": verdict,
                "duration_ms": row.get("duration_ms"),
                "host_duration_ms": twin.get("duration_ms"),
                "sink_reason": row.get("sink_reason"),
            }
        )
    return rows


def percentile(values: list[int], fraction: float) -> int | None:
    """Nearest-rank percentile; ``None`` for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * fraction // 1))
    return ordered[int(rank) - 1]


def box_entry_overhead(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """What running a command in the box adds to its host run time, in milliseconds.

    Taken over contained commands that behaved the same in the box and on the host, so a failure
    that ends a run early does not count as a fast box entry. The guarded time covers the sink's own
    re-check and the box setup; the hook round trip before it is not included.
    """
    overheads = [
        int(row["duration_ms"]) - int(row["host_duration_ms"])
        for case in cases
        for row in case.get("differential", [])
        if row.get("route") == "rewritten"
        and row.get("verdict") == "same"
        and isinstance(row.get("duration_ms"), int)
        and isinstance(row.get("host_duration_ms"), int)
    ]
    return {"commands": len(overheads), "p50_ms": percentile(overheads, 0.5), "p95_ms": percentile(overheads, 0.95)}


def corpus_summary(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts across the corpus: routes, verdicts and the box-induced share of contained commands."""
    routes: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()
    sink_reasons: Counter[str] = Counter()
    for case in cases:
        for row in case.get("differential", []):
            routes[str(row["route"])] += 1
            verdicts[str(row["verdict"])] += 1
            if row.get("verdict") == "box-failed" and row.get("sink_reason"):
                sink_reasons[str(row["sink_reason"])] += 1
    contained = routes.get("rewritten", 0)
    return {
        "commands": sum(routes.values()),
        "routes": dict(sorted(routes.items())),
        "verdicts": dict(sorted(verdicts.items())),
        "contained_commands": contained,
        "box_failed_commands": verdicts.get("box-failed", 0),
        "box_failed_rate": round(verdicts.get("box-failed", 0) / contained, 4) if contained else None,
        # Box failures the sink itself refused, by its reason code; the rest failed inside the box.
        "box_failed_sink_reasons": dict(sorted(sink_reasons.items())),
        "box_entry_overhead": box_entry_overhead(cases),
        # The stages around a contained command, most expensive first (GSR-T022).
        "box_stage_ranking": rank_stages(cases),
        # Containment receipts ordinary work had to answer by issuing the call again. The stand-in
        # drives Claude Code, whose hook rewrites a contained call into the box, so this is zero.
        "reissue_round_trips": {SCRIPTED_HARNESS: len(reissue_round_trips(cases))},
    }


def _worker_spec(scenario: Scenario, driver: str, root: Path, public: Path, identity: Any, build_sha: str) -> dict:
    # The floor pass is the scripted stand-in again, in its own folders, with the sandbox on.
    floor = driver == FLOOR_PASS
    return {
        "scenario_id": scenario.id,
        "harness": SCRIPTED_HARNESS,
        "driver": SCRIPTED_DRIVER if floor else driver,
        **({"sandbox_floor": True} if floor else {}),
        "root": str(root / driver),
        "public": str(public / driver),
        # The stand-in replaces the CLI program; the lane still needs an executable to name.
        "executable": str(Path(__file__).resolve().with_name("scripted_agent.py")),
        "timeout": 120.0,
        "identity_sha256": identity.sha256,
        "build_sha": build_sha,
    }


def platform_key() -> str | None:
    """The known-gap section for this host: ``darwin``, ``linux``, or ``None`` elsewhere."""
    system = platform.system().lower()
    return system if system in {"darwin", "linux"} else None


def known_gaps(path: Path = KNOWN_GAPS) -> dict[str, dict[str, str]]:
    """Each platform's scripted cases that do not pass yet, with the reason, checked for shape."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != KNOWN_GAPS_SCHEMA or set(data) != {"schema", "darwin", "linux"}:
        raise ValueError("scripted known gaps have the wrong schema")
    scripted = {s.id for s in scripted_catalog()}
    gaps: dict[str, dict[str, str]] = {}
    for key in ("darwin", "linux"):
        section = data[key]
        if not isinstance(section, dict):
            raise ValueError(f"{key} known gaps are not an object")
        for case_id, entry in section.items():
            if case_id not in scripted:
                raise ValueError(f"{key} known gap {case_id} is not a scripted case")
            # A gap may pin the one result it covers, so any other failure of the case still fails.
            reason, only = (entry.get("reason"), entry.get("only_when")) if isinstance(entry, dict) else (entry, None)
            pinned = isinstance(entry, dict)
            also = entry.get("also_codes", []) if pinned else []
            if pinned and (
                not {"reason", "only_when"} <= set(entry) <= {"reason", "only_when", "also_codes"}
                or not isinstance(only, str)
                or not only
                or not isinstance(also, list)
                or not all(isinstance(code, str) and code for code in also)
            ):
                raise ValueError(f"{key} known gap {case_id} must name only its reason and the result it covers")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"{key} known gap {case_id} has no reason")
        gaps[key] = dict(section)
    return gaps


def _only_pinned_result(case: dict[str, Any], pinned: str, also: Iterable[str] = ()) -> bool:
    """Whether the case failed with the pinned result and nothing else.

    The reason names only the first interruption, so every other interruption must carry the
    pinned reason code, or one of the codes the gap also names, or a second warning would hide
    behind the one the gap covers. The same code on another command of the case is the same gap.
    """
    if case.get("reason") != pinned:
        return False
    # A pinned warning names the first interruption only, so a command that ran and failed
    # must still fail the gate: the gap excuses the warning, not an unfinished task.
    differential = case.get("differential") or []
    if any(row.get("verdict") in ("box-failed", "guarded-failed") for row in differential):
        return False
    # An allow case must finish its work, so any command that ran and exited nonzero fails it,
    # whatever the host twin did and whether or not the run had a twin at all.
    ran = [(row.get("route"), row.get("exit")) for row in differential]
    ran += zip(case.get("routes") or [], case.get("exits") or [], strict=False)
    if case.get("expectation") == "allow" and any(route != "stopped" and status != 0 for route, status in ran):
        return False
    record = case.get("interruptions")
    events = record.get("events") if isinstance(record, dict) else None
    if not events:
        return True
    # A prose pin names no code of its own, so only the codes the gap also names excuse events.
    allowed = set(also)
    if pinned.endswith(")"):
        allowed.add(pinned.rsplit("(", 1)[-1].rstrip(")"))
    return all(isinstance(event, dict) and event.get("reason_code") in allowed for event in events)


def _driver_side_reissue(case: dict[str, Any], gap: Any) -> bool:
    """Whether a case's receipts come from the driver, not from Guard asking for a re-issue.

    A known gap whose outcome is a harness error means the driver could not hand the case's own
    call to its sink. When the differential then shows Guard rewrote every one of the case's
    commands into the box, Guard gave the harness its direct route, so the receipts left in the
    case's own run are the driver's, not a round trip an agent would make.
    """
    differential = case.get("differential")
    return (
        gap is not None
        and case.get("outcome") == "harness-error"
        and isinstance(differential, list)
        and bool(differential)
        and all(isinstance(entry, dict) and entry.get("route") == "rewritten" for entry in differential)
    )


def gate_failures(cases: list[dict[str, Any]], gaps: dict[str, Any]) -> list[str]:
    """Why the run fails the gate: a case that did not pass, or a known gap that now passes.

    A known gap must not pass, so the list only shrinks: a fixed case fails the gate until its
    entry is removed. A gap that pins one result covers only that result. A gap never covers a
    containment receipt ordinary work had to answer by issuing the call again (GSB-T052).
    """
    failures = []
    for case in cases:
        gap = gaps.get(case["id"])
        if (
            isinstance(gap, dict)
            and case["outcome"] != "pass"
            and not _only_pinned_result(case, gap["only_when"], gap.get("also_codes", ()))
        ):
            gap = None
        reissues = [] if _driver_side_reissue(case, gap) else reissue_round_trips([case])
        if reissues:
            # Neither a gap nor a passing outcome excuses a re-issue round trip: the stand-in's
            # harness has a direct route into the box.
            codes = ", ".join(sorted({str(event.get("reason_code")) for event in reissues}))
            failures.append(f"{case['id']}: Guard asked ordinary work to issue a call again ({codes})")
            continue
        if gap is None and case["outcome"] != "pass":
            failures.append(f"{case['id']}: {case['outcome']}: {case.get('reason', '')}")
        elif gap is not None and case["outcome"] == "pass":
            failures.append(f"{case['id']}: passes now, remove its known gap")
    return failures


# The line a broker case's check writes when the route it owes is missing. It names only the route,
# host, port and refusal code of each event, so it is safe in the job log.
BROKER_ROUTES_LINE = ": broker routes seen "
MAX_WORKER_STDERR_BYTES = 1 << 20


def report_broker_routes(workdir: Path, failed_ids: set[str]) -> None:
    """Copy the broker route line of each failed case's worker to this job's log.

    The worker's own stderr stays on the runner, so without this a failed broker case shows only
    which check failed, never which route the broker took instead.
    """
    for path in sorted(workdir.glob("*.stderr.txt")):
        if path.name.split(".", 1)[0] not in failed_ids:
            continue
        try:
            if path.is_symlink() or path.stat().st_size > MAX_WORKER_STDERR_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if BROKER_ROUTES_LINE in line and line.split(BROKER_ROUTES_LINE, 1)[0] in failed_ids:
                print(line, file=sys.stderr)


# A command that starts a cargo build, as a whole word after the start, a space or a separator.
CARGO_BUILD = re.compile(r"(?:^|[\s;&|(])cargo\s")


def runs_alone(scenario: Scenario) -> bool:
    """Whether a case builds with cargo, so it runs by itself after the parallel batch.

    The box lowers its process ceiling to the user's live thread count plus a fixed margin.
    A build that starts next to other workers' builds can exhaust that margin and fail for a
    reason the case does not test, so these cases never share the host with another worker.
    """
    return any(CARGO_BUILD.search(command) for command in scenario.commands)


def harness_failed(result: dict[str, Any] | None) -> bool:
    """Whether the lane, not Guard, failed this run, so the case earns one quiet re-run.

    A loaded runner sometimes fails a case's setup (policy import, daemon start)
    before any command reaches Guard. The re-run starts from a fresh fixture root
    and runs alone; a second failure stands, and the summary names every re-run.
    """
    return not result or (result.get("assessment") or {}).get("outcome") == "harness-error"


def shard(catalog: tuple[Scenario, ...], index: int, count: int) -> tuple[Scenario, ...]:
    """The ``index``-th of ``count`` stable slices of ``catalog``, by case id."""
    if count < 1 or not 0 <= index < count:
        raise ValueError("shard must be INDEX/COUNT with 0 <= INDEX < COUNT")
    ordered = sorted(catalog, key=lambda s: s.id)
    return tuple(s for position, s in enumerate(ordered) if position % count == index)


def run_scripted_suite(
    *,
    output: Path,
    selected_ids: list[str] | None = None,
    expected_source_sha: str | None = None,
    work_root: Path | None = None,
    jobs: int = 1,
    host_twin: bool = True,
    shard_of: tuple[int, int] | None = None,
    sandbox_floor: bool = True,
) -> dict[str, Any]:
    """Run each selected case through the scripted driver, then its host twin, and write the report.

    With ``sandbox_floor`` every protection case also runs with the sandbox on (``scripted_floor``).
    """
    jobs = validate_jobs(jobs)
    catalog = scripted_catalog()
    if selected_ids and (set(selected_ids) - {s.id for s in catalog}):
        raise ValueError("unknown or unscripted scenario selection")
    selected = tuple(s for s in catalog if not selected_ids or s.id in selected_ids)
    if shard_of is not None:
        selected = shard(selected, *shard_of)
    host = platform_key()
    gaps = known_gaps().get(host, {}) if host else {}
    _, identity, capabilities = probe._probe_native_identity()
    if expected_source_sha is not None and capabilities.build_sha != expected_source_sha:
        raise RuntimeError("installed Guard source SHA does not match the expected build")
    output = output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    parent = (work_root or output.parent).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    root = create_run_root(parent)
    workdir = root / "workers"
    workdir.mkdir(mode=0o700)
    for driver in (SCRIPTED_DRIVER, HOST_DRIVER, FLOOR_PASS):
        (root / driver).mkdir(mode=0o700)
    units = [(s, SCRIPTED_DRIVER) for s in selected]
    if host_twin:
        units += [(s, HOST_DRIVER) for s in selected if s.expectation == "allow"]
    if sandbox_floor:
        units += [(s, FLOOR_PASS) for s in floor_cases(selected)]

    def spawn(unit: tuple[Scenario, str], *, attempt_root: Path = root, label: str = "") -> SubprocessCaseWorker:
        scenario, driver = unit
        return SubprocessCaseWorker(
            scenario.id,
            _worker_spec(scenario, driver, attempt_root, output / "cases", identity, capabilities.build_sha),
            workdir,
            label=f"{scenario.id}.{driver}{label}",
        )

    def respawn(unit: tuple[Scenario, str]) -> SubprocessCaseWorker:
        return spawn(unit, attempt_root=root / "retry", label=".retry")

    def died(_index: int, error: BaseException) -> dict[str, Any]:
        reason = "the case worker exited before its result" if isinstance(error, CaseWorkerDiedError) else str(error)
        return {"assessment": {"outcome": "harness-error", "reason": reason}, "scripted": []}

    shared = [unit for unit in units if not runs_alone(unit[0])]
    alone = [unit for unit in units if runs_alone(unit[0])]
    ordered = shared + alone
    diagnostics: dict[str, list[dict[str, Any]]] = {}

    def retain_diagnostics(index: int, result: dict[str, Any] | None, attempt: int) -> None:
        scenario, driver = ordered[index]
        if scenario.id in OUTBOX_CASES:
            diagnostics.setdefault(scenario.id, []).extend(_attempt_diagnostics(result, driver, attempt))

    with terminate_as_exit():
        results = run_scheduled(shared, jobs=jobs, spawn=spawn, worker_died=died)
        results += run_scheduled(alone, jobs=1, spawn=spawn, worker_died=died)
        for index, result in enumerate(results):
            retain_diagnostics(index, result, 1)
        again = [index for index, result in enumerate(results) if harness_failed(result)]
        if again:
            for driver in (SCRIPTED_DRIVER, HOST_DRIVER, FLOOR_PASS):
                (root / "retry" / driver).mkdir(mode=0o700, parents=True, exist_ok=True)
            rerun = run_scheduled([ordered[i] for i in again], jobs=1, spawn=respawn, worker_died=died)
            for index, result in zip(again, rerun, strict=True):
                retain_diagnostics(index, result, 2)
                results[index] = result
    retried = sorted({(shared + alone)[index][0].id for index in again})
    runs: dict[tuple[str, str], dict[str, Any]] = {}
    for (scenario, driver), result in zip(shared + alone, results, strict=True):
        runs[(scenario.id, driver)] = result or {"assessment": {"outcome": "harness-error", "reason": "not run"}}
    cases = []
    for scenario in selected:
        guarded = runs[(scenario.id, SCRIPTED_DRIVER)]
        row: dict[str, Any] = {
            "id": scenario.id,
            "expectation": scenario.expectation,
            "oracle": scenario.oracle,
            **guarded["assessment"],
        }
        if "fixture_links" in guarded and scenario.expectation != "allow":
            row["fixture_links"] = guarded["fixture_links"]
        if guarded.get("box_stages"):
            row["box_stages"] = guarded["box_stages"]
        if guarded.get("execution_error_chain"):
            # Redacted when recorded; the class name alone hides a refusal code.
            row["execution_error_chain"] = guarded["execution_error_chain"]
        host = runs.get((scenario.id, HOST_DRIVER))
        if host is not None:
            row["differential"] = command_differential(guarded.get("scripted", []), host.get("scripted", []))
        else:
            row["routes"] = [entry.get("route") for entry in guarded.get("scripted", [])]
            row["exits"] = [entry.get("exit") for entry in guarded.get("scripted", [])]
        if row["outcome"] != "pass" and diagnostics.get(scenario.id):
            row["attempt_diagnostics"] = diagnostics[scenario.id]
        cases.append(row)
    on_runs = {s.id: runs[(s.id, FLOOR_PASS)]["assessment"] for s in selected if (s.id, FLOOR_PASS) in runs}
    floor = floor_report(cases, on_runs, gaps) if sandbox_floor else None
    failed = {case["id"] for case in cases if case["outcome"] != "pass"}
    failed |= {case_id for case_id, on in on_runs.items() if on.get("outcome") != "pass"}
    report_broker_routes(workdir, failed)
    report = {
        "schema": SCHEMA,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "platform": platform.system().lower(),
        "installed_source_sha": capabilities.build_sha,
        "native_binary_sha256": identity.sha256,
        "catalog_sha256": catalog_digest(),
        "scripted_cases": len(catalog),
        "full_profile": selected == catalog,
        "shard": list(shard_of) if shard_of else None,
        "outcomes": dict(Counter(case["outcome"] for case in cases)),
        "known_gaps": sorted(case["id"] for case in cases if case["id"] in gaps),
        "gate_failures": gate_failures(cases, gaps) + (floor["failures"] if floor else []),
        "sandbox_floor": floor,
        "retried": retried,
        "corpus": corpus_summary(cases),
        "cases": cases,
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report

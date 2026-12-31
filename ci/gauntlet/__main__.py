"""Command-line entry point for real-agent acceptance and evidence verification."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import signal
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .browser_cases import BROWSER_CATALOG
from .catalog import CATALOG, CONNECTOR_CATALOG, load_catalog
from .comparison_cli import add_commands, dispatch
from .enforced_mode import ADVISORY, ENFORCEMENT_MODES, MODE_VARIABLE
from .harness_effort import EFFORT_VARIABLE, HARNESS_EFFORTS
from .parallel import qualification_jobs
from .provider import REASONING_EFFORTS


def main(argv: list[str] | None = None) -> int:
    """Dispatch Gauntlet commands and return a process exit status."""
    parser = argparse.ArgumentParser(description="Guard Gauntlet: real agents, real tools, observed protection")
    sub = parser.add_subparsers(dest="command", required=True)
    add_commands(sub)
    listing = sub.add_parser("list", help="List the fixed required scenarios without running them")
    listing.add_argument(
        "--catalog", choices=("core", "connector-setup", "browser", "frozen-core-v1", "frozen-core-v2"), default="core"
    )
    run = sub.add_parser("run", help="Run actual Oh My Pi with a live inference provider")
    run.add_argument("--expected-source-sha")
    run.add_argument("--candidate-sha", help="PR head when testing its exact two-parent merge")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--provider-url", default=os.environ.get("GUARD_GAUNTLET_PROVIDER_URL"))
    run.add_argument("--model", default=os.environ.get("GUARD_GAUNTLET_MODEL"))
    run.add_argument("--provider-identity", default=os.environ.get("GUARD_GAUNTLET_PROVIDER_IDENTITY"))
    run.add_argument(
        "--reasoning-effort",
        choices=REASONING_EFFORTS,
        default=os.environ.get("GUARD_GAUNTLET_REASONING_EFFORT") or None,
        help="Pin the provider's reasoning_effort on every relayed request (for example GPT 6 Luna High)",
    )
    run.add_argument("--api-key-env", default="GUARD_GAUNTLET_API_KEY")
    run.add_argument("--allow-loopback-provider", action="store_true")
    run.add_argument(
        "--scripted-model",
        action="store_true",
        help="Drive the real CLI with a loopback model that asks for the case's commands; no inference, "
        "never merge-qualifying",
    )
    run.add_argument(
        "--native-luna-route",
        action="store_true",
        help="Run OpenAI Luna (openai-codex/gpt-6-luna) through the existing Oh My Pi ChatGPT login; "
        "medium effort unless --reasoning-effort high or low",
    )
    run.add_argument(
        "--native-route",
        metavar="PROVIDER/MODEL",
        help="Like --native-luna-route, through another pinned native OMP backend "
        "(for example devin/swe-2 or mistral/devstral-latest)",
    )
    run.add_argument("--sdk-root", type=Path, help="Pinned SDK directory for --native-luna-route (default: from omp)")
    run.add_argument(
        "--fallback-route",
        metavar="PROVIDER/MODEL",
        help="Open-weight native OMP backend the rest of a core run moves to once most recent case attempts "
        "are inference errors (for example mistral/devstral-latest)",
    )
    run.add_argument("--case", action="append", dest="cases", help="Targeted runs are never full-profile qualification")
    run.add_argument("--timeout", type=float, default=300, help="Per-scenario host deadline in seconds")
    run.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="Concurrent isolated case workers (1-8; default 1 runs cases sequentially in-process)",
    )
    run.add_argument("--max-inference-rounds", type=int, default=32)
    run.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop scheduling new cases after the first false positive or false negative; a case the model "
        "never exercised, a dead provider round or a host-tool failure is recorded and the run continues",
    )
    run.add_argument(
        "--case-retries",
        type=int,
        default=0,
        help="Re-run a case this many times when the model never exercised it, the provider round died "
        "or a host tool failed; a false positive or false negative is never re-run",
    )
    run.add_argument(
        "--host-slots",
        type=int,
        default=os.environ.get("GUARD_GAUNTLET_HOST_SLOTS"),
        help="Host-wide cap on running cases via shared slot files (1-64; POSIX only)",
    )
    run.add_argument(
        "--slot-dir",
        type=Path,
        default=os.environ.get("GUARD_GAUNTLET_SLOT_DIR"),
        help="Directory of host slot files (default ~/.cache/hol-guard-gauntlet/slots)",
    )
    run.add_argument(
        "--max-load",
        type=float,
        default=os.environ.get("GUARD_GAUNTLET_MAX_LOAD"),
        help="Start new cases only while the 1-minute host load average is at or below this (POSIX only)",
    )
    run.add_argument(
        "--max-load-wait",
        type=float,
        default=os.environ.get("GUARD_GAUNTLET_MAX_LOAD_WAIT"),
        help="Total seconds to wait on host load before proceeding anyway (default 180; requires --max-load)",
    )
    run.add_argument("--omp", help="Path to the repository-pinned Oh My Pi executable")
    run.add_argument(
        "--harness",
        choices=("omp", "claude-code", "codex", "cursor"),
        default="omp",
        help="Agent CLI to drive. omp (default) is the qualification harness; claude-code, codex and cursor "
        "run through their own login and Guard's installed hooks and are never merge-qualifying",
    )
    run.add_argument("--harness-cli", help="Path to the claude, codex or cursor-agent executable (default: PATH)")
    run.add_argument("--harness-model", help="Model for --harness claude-code, codex or cursor (default: the CLI's)")
    run.add_argument(
        "--harness-effort",
        choices=HARNESS_EFFORTS,
        help="Reasoning effort for --harness claude-code or codex (default: the lane's own)",
    )
    run.add_argument("--work-root", type=Path, help="Parent for newly created disposable fixtures")
    run.add_argument(
        "--profile",
        choices=(
            "core",
            "contained-bun-vitest",
            "full-tasks",
            "approval-retry",
            "connector-setup",
            "browser",
            "isolated-account",
            "paired-omp",
            "frozen-core-v2",
        ),
        default="core",
        help="Core, matched Oh My Pi trials, frozen comparison, contained Bun/Vitest, full developer tasks, "
        "the approve-then-retry lane, the connector-setup lane, the browser lane or the isolated-account lane "
        "(only core qualifies a merge; isolated-account needs a host prepared by isolated_account_setup.sh)",
    )
    run.add_argument(
        "--enforcement-mode",
        choices=ENFORCEMENT_MODES,
        default=ADVISORY,
        help="enforced judges protection cases by their enforced-mode expectation (ADR 0025)",
    )
    run.add_argument(
        "--full-task-mode",
        choices=("discover", "enforce"),
        default="enforce",
        help="discover runs full tasks under Watch and lists every would-have-stopped verdict",
    )
    run.add_argument(
        "--contained-test-project",
        type=Path,
        help="Explicit fixture project for --profile contained-bun-vitest; dependencies are never installed",
    )
    from . import full_task_cli

    full_task_cli.add_arguments(run)
    installed = sub.add_parser(
        "installed",
        help="Installed acceptance: run the shipped executable's own install and hooks (never a merge gate)",
    )
    installed.add_argument("--runtime", type=Path, required=True, help="The hol-guard executable under test")
    installed.add_argument(
        "--harness",
        nargs="+",
        default=["claude-code", "codex", "muse", "omp", "zcode"],
        help="Harnesses to install and check",
    )
    installed.add_argument(
        "--repeat",
        type=int,
        default=10,
        help="Times each replay case runs against identical input; any disagreement fails the lane",
    )
    installed.add_argument(
        "--require-frozen",
        action="store_true",
        help="Refuse a wheel console script; accept only the frozen bundle the Desktop app installs",
    )
    installed.add_argument(
        "--no-aged-store",
        dest="aged_store",
        action="store_false",
        help="Skip the pass that installs over a home with upgrade history",
    )
    installed.add_argument(
        "--uninstall-restore",
        action="store_true",
        help="Also seed user settings, install and uninstall every harness, and require the bytes back unchanged",
    )
    installed.add_argument("--output", type=Path, required=True)
    installed.add_argument("--keep-work", action="store_true", help="Keep the lane's homes even when it passes")
    installed.add_argument(
        "--report-only",
        action="store_true",
        help="Write and print the findings but exit 0; for runs that test the lane rather than the build",
    )
    scripted = sub.add_parser(
        "scripted",
        help="Issue each shell case's own commands through Guard's installed hooks with no model, "
        "and compare each ordinary-work case with the same commands run on the host",
    )
    scripted.add_argument("--output", type=Path, required=True)
    scripted.add_argument("--case", action="append", dest="cases", help="Run only this scripted case (repeatable)")
    scripted.add_argument("--expected-source-sha")
    scripted.add_argument("--work-root", type=Path)
    scripted.add_argument("--jobs", type=int, default=1)
    scripted.add_argument("--no-host-twin", action="store_true", help="Skip the host runs and the differential")
    scripted.add_argument(
        "--no-sandbox-floor",
        action="store_true",
        help="Skip the second run of each protection case with the sandbox on (the floor gate)",
    )
    scripted.add_argument(
        "--shipped-default",
        action="store_true",
        help="Leave the sandbox as this host ships it in the first pass, instead of turning it off",
    )
    scripted.add_argument(
        "--protection-only",
        action="store_true",
        help="Select only the protection cases the floor gate compares, with the sandbox off and on",
    )
    scripted.add_argument("--shard", help="Run only slice INDEX/COUNT of the selection, by case id")
    threats = sub.add_parser(
        "coverage", help="Report catalog coverage by catastrophe class, invariant and platform from the threat tags"
    )
    threats.add_argument("--markdown", type=Path, help="Also write the coverage map as a Markdown table")
    verify = sub.add_parser("verify", help="Independently reconcile a complete evidence package")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--expected-sha", required=True)
    verify.add_argument("--source-root", type=Path, help="Candidate checkout read only as data by a trusted verifier")
    verify.add_argument("--source-manifest", type=Path, help="Independently fetched immutable GitHub blob manifest")
    pack = sub.add_parser("pack", help="Verify and export only public qualification evidence")
    pack.add_argument("directory", type=Path)
    pack.add_argument("--expected-sha", required=True)
    pack.add_argument("--output", type=Path, required=True)
    pack.add_argument("--pr", type=int, help="Pull request receiving the inline public bundle")
    pack.add_argument("--dispatch-inputs", type=Path, help="Write bounded JSON for gh workflow run --json")
    pack.add_argument("--attest-real-inference", action="store_true")
    verify.add_argument(
        "--exploratory", action="store_true", help="Do not treat old-runtime exploration as merge proof"
    )
    qualify = sub.add_parser(
        "qualify", help="Cached build-and-run qualification driver; run it from a trusted main checkout"
    )
    qualify.add_argument("--sha", required=True, help="Full commit of the tested source or test merge")
    qualify.add_argument("--candidate-sha", help="PR head when qualifying its exact two-parent test merge")
    # The ceiling is spelled here rather than imported so the parser stays cheap to build;
    # `test_attempt_budget` pins it to `qualify.ATTEMPT_LIMIT`, which does the rejecting.
    qualify.add_argument("--attempts", type=int, default=2, help="Bounded fresh runs (1-10)")
    qualify.add_argument(
        "--jobs",
        type=int,
        default=qualification_jobs(),
        help="Concurrent isolated cases (default: half the host CPUs, bounded to 1-8)",
    )
    qualify.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop scheduling cases after the first product failure (default: run the whole catalog "
        "so one round reports every failure)",
    )
    qualify.add_argument(
        "--case-retries",
        type=int,
        default=2,
        help="Per-case re-runs each attempt spends on a case the model never exercised (0 disables)",
    )
    qualify.add_argument(
        "--host-slots",
        type=int,
        default=os.environ.get("GUARD_GAUNTLET_HOST_SLOTS") or 8,
        help="Host-wide cap on running cases (1-64)",
    )
    qualify.add_argument(
        "--max-load",
        type=float,
        default=float(os.cpu_count() or 1),
        help="Start new cases only while the 1-minute host load average is at or below this (default: CPU count)",
    )
    qualify.add_argument(
        "--max-load-wait",
        type=float,
        default=180.0,
        help="Total seconds to wait on host load before proceeding anyway",
    )
    qualify.add_argument("--effort", choices=("medium", "high", "low"), default="medium")
    qualify.add_argument("--native-route", help="Explicit pinned native OMP backend (default: Luna)")
    qualify.add_argument(
        "--fallback-route",
        default="mistral/devstral-latest",
        help="Open-weight native OMP backend a run moves to when the primary lane check fails "
        "or a round is lost to inference errors; 'none' turns the swap off (default: mistral/devstral-latest)",
    )
    qualify.add_argument("--cache-root", type=Path, default=Path.home() / ".cache" / "hol-guard-gauntlet")
    qualify.add_argument(
        "--run-root",
        type=Path,
        help="New directory for this driver's work and evidence (default /tmp/hol-guard-gauntlet-<uid>/<sha>-<stamp>)",
    )
    qualify.add_argument(
        "--work-parent",
        type=Path,
        help="Parent for per-attempt fixture work dirs (default ~/gw); not in a hidden folder",
    )
    qualify.add_argument(
        "--wheel", type=Path, help="Prebuilt native wheel; required on hosts other than macOS and Linux x86_64"
    )
    qualify.add_argument(
        "--wheel-release-assets",
        type=Path,
        help="Directory of command packs that --wheel's build exported, served to the extension-control cases",
    )
    qualify.add_argument(
        "--release-profile-wheel",
        action="store_true",
        help="Build the tested wheel with the production release profile (fat LTO) "
        "instead of the faster development profile",
    )
    qualify.add_argument("--sdk-root", type=Path, help="Pinned SDK directory; skips the lock-keyed SDK cache")
    qualify.add_argument("--keep-work", action="store_true", help="Keep passing attempts' work roots")
    qualify.add_argument(
        "--prepare-only",
        action="store_true",
        help="Set up the SDK, wheel and installed candidate, print their paths and stop; "
        "for local `run` invocations, never qualifies",
    )
    qualify.add_argument("--timeout", type=float, default=300)
    qualify.add_argument("--max-inference-rounds", type=int, default=32)
    args = parser.parse_args(argv)
    if args.command == "run":
        # Case workers inherit the lane's environment, so every case judges in the same mode. The
        # selected mode is published even when it is advisory, so an inherited value never wins.
        os.environ[MODE_VARIABLE] = args.enforcement_mode
        # Published the same way, so an effort inherited from the shell never wins.
        os.environ.pop(EFFORT_VARIABLE, None)
        if args.harness_effort:
            os.environ[EFFORT_VARIABLE] = args.harness_effort
    try:
        if (result := dispatch(args)) is not None:
            return result
        if args.command == "list":
            catalog = load_catalog(
                {"connector-setup": CONNECTOR_CATALOG, "browser": BROWSER_CATALOG}.get(args.catalog, CATALOG)
            )
            rows = [{"id": s.id, "expectation": s.expectation, "oracle": s.oracle} for s in catalog]
            print(json.dumps(rows, indent=2))
            return 0
        if args.command == "scripted":
            from .scripted import run_scripted_suite, scripted_catalog
            from .scripted_floor import floor_cases

            if args.protection_only:
                if args.cases or args.shipped_default or args.no_sandbox_floor:
                    parser.error("--protection-only picks the cases and runs them with the sandbox off and on")
                args.cases = [scenario.id for scenario in floor_cases(scripted_catalog())]
            shard_of = None
            if args.shard:
                index, _, count = args.shard.partition("/")
                if not (index.isdigit() and count.isdigit()):
                    parser.error("--shard must be INDEX/COUNT")
                shard_of = (int(index), int(count))
            report = run_scripted_suite(
                output=args.output,
                selected_ids=args.cases,
                expected_source_sha=args.expected_source_sha,
                work_root=args.work_root,
                jobs=args.jobs,
                host_twin=not args.no_host_twin,
                shard_of=shard_of,
                sandbox_floor=not args.no_sandbox_floor,
                shipped_default=args.shipped_default,
            )
            shown = {key: report[key] for key in ("outcomes", "known_gaps", "gate_failures", "corpus")}
            if report["sandbox_floor"]:
                shown["sandbox_floor"] = {k: v for k, v in report["sandbox_floor"].items() if k != "cases"}
            print(json.dumps(shown, indent=2))
            return 1 if report["gate_failures"] else 0
        if args.command == "coverage":
            from .threat_tags import coverage_report, render_markdown

            report = coverage_report()
            if args.markdown:
                args.markdown.write_text(render_markdown(report), encoding="utf-8")
            print(json.dumps(report, indent=2))
            return 1 if report["failures"] else 0
        if args.command == "installed":
            from .harness_case import require_account_database
            from .installed_lane import run_lane

            if not 1 <= args.repeat <= 100:
                raise ValueError("--repeat is supported from 1 through 100")
            require_account_database()
            evidence = run_lane(
                runtime_path=args.runtime,
                harnesses=list(args.harness),
                repeat=args.repeat,
                require_frozen=args.require_frozen,
                aged_store=args.aged_store,
                uninstall_restore=args.uninstall_restore,
                output=args.output,
                work_root=(args.output / "work") if args.keep_work else None,
            )
            print(json.dumps({key: evidence[key] for key in ("version", "accepted", "failures") if key in evidence}))
            # The lane asserts against the shipped build, so a run on a pull
            # request that only changes the lane would fail for defects the
            # change did not introduce and cannot fix. Report-only keeps those
            # findings visible without turning the product's current state into
            # a merge gate; the scheduled and dispatched runs stay strict.
            if args.report_only:
                return 0
            return 0 if evidence.get("accepted") else 1
        if args.command == "pack":
            from .bundle import pack as pack_bundle
            from .verify import verify_report

            verify_report(args.directory, expected_sha=args.expected_sha)
            digest = pack_bundle(args.directory, args.output)
            if args.dispatch_inputs is not None:
                from .submission import inline_dispatch_inputs

                inputs = inline_dispatch_inputs(
                    args.output,
                    candidate_sha=args.expected_sha,
                    pr_number=args.pr or 0,
                    attested=args.attest_real_inference,
                )
                with args.dispatch_inputs.open("x", encoding="utf-8") as stream:
                    json.dump(inputs, stream)
            print(json.dumps({"path": str(args.output), "sha256": digest}))
            return 0
        if args.command == "verify":
            from .verify import verify_report

            print(
                json.dumps(
                    verify_report(
                        args.directory,
                        expected_sha=args.expected_sha,
                        require_qualified=not args.exploratory,
                        source_root=args.source_root,
                        source_manifest=args.source_manifest,
                    ),
                    indent=2,
                )
            )
            return 0
        if args.command == "qualify":
            from .qualify import main as qualify_main

            return qualify_main(args)
        full_task_cli.validate(args)
        if args.profile in {"connector-setup", "browser"} and args.harness == "omp":
            raise ValueError(f"--profile {args.profile} runs through an installed harness CLI, not the omp lane")
        if args.harness != "omp":
            return _run_harness(args)
        if args.harness_cli or args.harness_model or args.harness_effort:
            raise ValueError(
                "--harness-cli, --harness-model and --harness-effort need --harness claude-code, codex or cursor"
            )
        backend = None
        if args.native_route:
            from .luna_route import parse_backend

            backend = parse_backend(args.native_route)
            args.native_luna_route = True
        if args.fallback_route is not None:
            from .luna_route import parse_backend

            parse_backend(args.fallback_route)
            if not args.native_luna_route or args.profile != "core":
                raise ValueError("--fallback-route needs a native route and the core profile")
        if args.scripted_model:
            if args.native_luna_route or args.provider_url or args.model or args.provider_identity:
                raise ValueError("--scripted-model is its own provider; omit provider and route options")
            if args.profile != "core":
                raise ValueError("--scripted-model runs the core profile")
        elif args.native_luna_route:
            if args.provider_url or args.model or args.provider_identity or args.allow_loopback_provider:
                raise ValueError("--native-luna-route selects the provider, model, identity and loopback itself")
            from .luna_route import BACKEND, BACKENDS, DEFAULT_EFFORT

            efforts = BACKENDS[backend or BACKEND]
            args.reasoning_effort = args.reasoning_effort or DEFAULT_EFFORT
            if args.reasoning_effort not in efforts:
                label = "/".join(backend) if backend else "Luna"
                raise ValueError(f"--native-luna-route supports {label} " + " or ".join(efforts))
        elif not args.provider_url or not args.model or not args.provider_identity:
            raise ValueError("live provider URL, model and provider identity are required; there is no mock fallback")
        if not 30 <= args.timeout <= 1800 or not 1 <= args.max_inference_rounds <= 128:
            raise ValueError("host timeout or inference-round budget is outside supported bounds")
        # argparse does not apply choices to an environment-supplied default.
        if args.reasoning_effort is not None and args.reasoning_effort not in REASONING_EFFORTS:
            raise ValueError("unsupported reasoning effort; use " + ", ".join(REASONING_EFFORTS))
        from .case_retry import MAX_CASE_RETRIES
        from .parallel import MAX_SLOTS, validate_jobs

        validate_jobs(args.jobs)
        if isinstance(args.case_retries, bool) or not 0 <= args.case_retries <= MAX_CASE_RETRIES:
            raise ValueError(f"--case-retries must be an integer from 0 to {MAX_CASE_RETRIES}")
        if args.profile != "core" and args.case_retries:
            raise ValueError("--case-retries is only supported by the core profile")
        if args.profile not in ("core", "full-tasks") and args.jobs != 1:
            raise ValueError("--jobs is only supported by the core and full-tasks profiles")
        if args.profile != "full-tasks" and args.full_task_mode != "enforce":
            raise ValueError("--full-task-mode requires --profile full-tasks")
        if args.profile == "full-tasks" and (
            args.fail_fast or args.host_slots is not None or args.max_load is not None
        ):
            raise ValueError("--fail-fast, --host-slots and --max-load are only supported by the core profile")
        if args.profile == "core" and args.contained_test_project is not None:
            raise ValueError("--contained-test-project requires --profile contained-bun-vitest")
        if args.profile == "contained-bun-vitest" and args.contained_test_project is None:
            raise ValueError("--profile contained-bun-vitest requires --contained-test-project")
        if args.profile == "contained-bun-vitest" and args.cases:
            raise ValueError("--case is only supported by the core profile")
        if args.profile == "contained-bun-vitest" and (
            args.fail_fast or args.host_slots is not None or args.max_load is not None
        ):
            raise ValueError("--fail-fast, --host-slots and --max-load are only supported by the core profile")
        if args.slot_dir is not None and args.host_slots is None:
            raise ValueError("--slot-dir requires --host-slots")
        if args.host_slots is not None and not 1 <= args.host_slots <= MAX_SLOTS:
            raise ValueError(f"--host-slots must be an integer from 1 to {MAX_SLOTS}")
        if args.host_slots is not None and os.name == "nt":
            raise ValueError("--host-slots requires a POSIX host")
        if args.max_load is not None and not (math.isfinite(args.max_load) and args.max_load > 0):
            raise ValueError("--max-load must be a positive finite number")
        if args.max_load is not None and os.name == "nt":
            raise ValueError("--max-load requires a POSIX host")
        if args.max_load_wait is not None and not (math.isfinite(args.max_load_wait) and args.max_load_wait >= 0):
            raise ValueError("--max-load-wait must be a finite number >= 0")
        if args.max_load_wait is not None and args.max_load is None:
            raise ValueError("--max-load-wait requires --max-load")
        api_key = os.environ.pop(args.api_key_env, None)
        if not api_key and not args.allow_loopback_provider and not args.native_luna_route and not args.scripted_model:
            raise ValueError("configure a dedicated inference API key; missing inference cannot pass")
        from .contained import run_contained_profile
        from .runner import run_suite
        from .scripted_model import scripted_provider

        route_health: Callable[[], str | None] | None = None
        breaker = None
        with contextlib.ExitStack() as stack:
            if args.native_luna_route:
                from .luna_route import NativeLunaRoute

                # Unwind the context manager on SIGTERM/SIGHUP so the adapter is always reaped.
                for name in (signal.SIGTERM, getattr(signal, "SIGHUP", None)):
                    if name is None:
                        continue
                    signal.signal(name, lambda number, _frame: sys.exit(128 + number))

                route = stack.enter_context(
                    NativeLunaRoute(
                        omp=args.omp,
                        sdk_root=args.sdk_root,
                        effort=args.reasoning_effort,
                        **({"backend": backend} if backend else {}),
                    )
                )
                provider = route.provider(max_rounds=args.max_inference_rounds, timeout=min(args.timeout, 120))
                route_health = route.health
                if args.fallback_route is not None:
                    breaker = _route_breaker(args, stack, provider, route_health, backend)
                    route_health = breaker.health
            elif args.scripted_model:
                provider = scripted_provider(args.max_inference_rounds, min(args.timeout, 120))
            else:
                provider = {
                    "base_url": args.provider_url,
                    "model": args.model,
                    "api_key": api_key,
                    "identity": args.provider_identity,
                    "allow_loopback": args.allow_loopback_provider,
                    "max_rounds": args.max_inference_rounds,
                    "timeout": min(args.timeout, 120),
                    "reasoning_effort": args.reasoning_effort,
                }
            if args.profile == "paired-omp":
                from .paired_omp import run_pilot

                report = run_pilot(
                    output=args.output,
                    expected_source_sha=args.expected_source_sha,
                    omp=args.omp,
                    work_root=args.work_root,
                    provider=provider,
                    timeout=args.timeout,
                )
            elif args.profile == "full-tasks":
                report = full_task_cli.run_profile(args, provider)
            elif args.profile == "contained-bun-vitest":
                report = run_contained_profile(
                    expected_source_sha=args.expected_source_sha,
                    output=args.output,
                    provider=provider,
                    test_project=args.contained_test_project,
                    model_timeout=args.timeout,
                    omp=args.omp,
                    work_root=args.work_root,
                    candidate_sha=args.candidate_sha,
                )
            else:
                report = run_suite(
                    expected_source_sha=args.expected_source_sha,
                    output=args.output,
                    provider=provider,
                    model_timeout=args.timeout,
                    selected_ids=args.cases,
                    omp=args.omp,
                    work_root=args.work_root,
                    candidate_sha=args.candidate_sha,
                    jobs=args.jobs,
                    fail_fast=args.fail_fast,
                    case_retries=args.case_retries,
                    route_health=route_health,
                    breaker=breaker,
                    host_slots=args.host_slots,
                    slot_dir=args.slot_dir,
                    max_load=args.max_load,
                    max_load_wait=args.max_load_wait if args.max_load_wait is not None else 180.0,
                    profile=args.profile,
                )
        print(
            json.dumps(
                {
                    "pass": report["pass"],
                    "merge_qualified": report["merge_qualified"],
                    "scenarios": len(report["cases"]),
                    "profile": report.get("profile", "core"),
                    "evidence": str(args.output),
                }
            )
        )
        return 0 if report["pass"] else 1
    except (ValueError, RuntimeError, OSError) as exc:
        print(json.dumps({"pass": False, "error_type": type(exc).__name__, "error": str(exc)}), file=sys.stderr)
        return 2


def _route_breaker(
    args: argparse.Namespace,
    stack: contextlib.ExitStack,
    provider: dict[str, Any],
    health: Callable[[], str | None],
    backend: tuple[str, str] | None,
) -> Any:
    """A breaker that starts the fallback adapter only when the run needs it."""
    from .luna_route import BACKEND, BACKENDS, NativeLunaRoute, parse_backend, sdk_root_for
    from .route_breaker import RouteBreaker

    fallback = parse_backend(args.fallback_route)
    if fallback == (backend or BACKEND):
        return RouteBreaker(provider, health=health, start_fallback=None)
    efforts = BACKENDS[fallback]
    effort = args.reasoning_effort if args.reasoning_effort in efforts else efforts[0]

    def start() -> tuple[dict[str, Any], Callable[[], str | None]]:
        from . import lane_preflight

        # Adapter readiness proves only a listening socket; one real exchange proves the
        # fallback can answer before every remaining case is committed to it.
        lane_preflight.check_lane(sdk_root_for(args.omp, args.sdk_root), effort=effort, backend=fallback)
        route = stack.enter_context(
            NativeLunaRoute(omp=args.omp, sdk_root=args.sdk_root, effort=effort, backend=fallback)
        )
        return route.provider(max_rounds=args.max_inference_rounds, timeout=min(args.timeout, 120)), route.health

    return RouteBreaker(provider, health=health, start_fallback=start, fallback_name="/".join(fallback))


def _run_harness(args: argparse.Namespace) -> int:
    """Drive a non-omp agent CLI; inference goes through that CLI's own login."""
    if (
        args.native_luna_route
        or args.native_route
        or args.provider_url
        or args.provider_identity
        or args.allow_loopback_provider
        or args.model
        or args.reasoning_effort
        or args.omp
        or args.fallback_route
    ):
        raise ValueError("--harness uses the CLI's own login and model; omit provider, Luna and omp options")
    if args.scripted_model and (args.harness != "codex" or args.profile != "core" or args.harness_model):
        raise ValueError("--scripted-model with --harness runs the codex core profile and picks its own model")
    if (
        args.fail_fast
        or args.host_slots is not None
        or args.slot_dir is not None
        or args.max_load is not None
        or args.case_retries
    ):
        raise ValueError(
            "--fail-fast, --case-retries, --host-slots and --max-load are only supported by the omp harness"
        )
    if args.profile not in {"core", "frozen-core-v2", "full-tasks", "approval-retry", "connector-setup", "browser"}:
        raise ValueError(
            "--harness supports core, frozen-core-v2, full-tasks, approval-retry, connector-setup and browser"
        )
    if args.profile != "full-tasks" and args.full_task_mode != "enforce":
        raise ValueError("--full-task-mode requires --profile full-tasks")
    if not 30 <= args.timeout <= 1800:
        raise ValueError("host timeout is outside supported bounds")
    from .harness_case import require_account_database

    # All managed installs, including Cursor, acquire the lifecycle lock.
    # Fail before setting up a lane if the OS account cannot be resolved.
    require_account_database()
    if args.profile == "full-tasks":
        from .full_task_cli import run_harness_profile

        report = run_harness_profile(args)
    elif args.profile in {"approval-retry", "connector-setup", "browser"}:
        from .approval_retry_suite import run_approval_retry_suite

        report = run_approval_retry_suite(
            catalog_path={"connector-setup": CONNECTOR_CATALOG, "browser": BROWSER_CATALOG}.get(args.profile),
            harness=args.harness,
            expected_source_sha=args.expected_source_sha,
            output=args.output,
            model_timeout=args.timeout,
            selected_ids=args.cases,
            executable=args.harness_cli,
            model=args.harness_model,
            work_root=args.work_root,
            candidate_sha=args.candidate_sha,
        )
    else:
        from .harness_suite import run_harness_suite

        report = run_harness_suite(
            frozen=args.profile == "frozen-core-v2",
            harness=args.harness,
            expected_source_sha=args.expected_source_sha,
            output=args.output,
            model_timeout=args.timeout,
            selected_ids=args.cases,
            executable=args.harness_cli,
            model=args.harness_model,
            work_root=args.work_root,
            candidate_sha=args.candidate_sha,
            jobs=args.jobs,
            model_stub=args.scripted_model,
        )
    print(
        json.dumps(
            {
                "harness": args.harness,
                "profile": args.profile,
                "pass": report["pass"],
                "merge_qualified": False,
                "scenarios": len(report["cases"]),
                "outcomes": report["outcomes"],
                "evidence": str(args.output),
            }
        )
    )
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

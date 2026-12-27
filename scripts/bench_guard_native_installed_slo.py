#!/usr/bin/env python3
"""Measure installed adapter-to-decision native runtime SLOs.

Synthetic requests cross the daemon adapter boundary; output is aggregate-only.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os  # noqa: F401
import subprocess  # noqa: F401
import sys
import tempfile
import time  # noqa: F401
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import cast

_REPO_ROOT = Path(__file__).resolve().parents[1]
# Run directly, this folder leads the import path and its `ci` package hides the repository's own
# `ci`, which holds the daemon harness. Every module here is imported as `scripts.…` instead.
if __name__ == "__main__":
    sys.path[:] = [entry for entry in sys.path if Path(entry or ".").resolve() != _REPO_ROOT / "scripts"]
if str(_REPO_ROOT) not in sys.path:
    sys.path.append(str(_REPO_ROOT))

_PROBE_SPEC = importlib.util.spec_from_file_location(
    "hol_guard_installed_default_probe",
    _REPO_ROOT / "ci/native_runtime/probe_native_default_auto.py",
)
if _PROBE_SPEC is None or _PROBE_SPEC.loader is None:
    raise RuntimeError("native_installed_slo_failed: installed hook probe could not be loaded")
_PROBE_MODULE = importlib.util.module_from_spec(_PROBE_SPEC)
_PROBE_SPEC.loader.exec_module(_PROBE_MODULE)
_installed_hook_corpus = _PROBE_MODULE._installed_hook_corpus
from scripts.bench_guard_native_installed_slo_runtime import (  # noqa: E402
    _clear_proof_overrides,
    _readiness_samples,
    _require,
    _runtime_summary,
)
from scripts.native_slo_activity import SloActivity  # noqa: E402
from scripts.native_slo_adapter import (  # noqa: E402
    Observation,
    process_rss_bytes,
    route_matrix,
    source_payloads,
)
from scripts.native_slo_baseline import (  # noqa: E402, F401
    steady_state_rss_baseline as _steady_state_rss_baseline,
)
from scripts.native_slo_benchmark_stages import (  # noqa: E402
    _observe_with_progress,
    _run_cold,
    _run_recovery,
    _run_serialized_warmup,
    _wire_request,  # noqa: F401
)
from scripts.native_slo_capacity import (  # noqa: E402, F401
    _stabilize_ready_hook_workers,
    measure_capacity,
)
from scripts.native_slo_contract import SIZE_CLASSES  # noqa: E402
from scripts.native_slo_failure_reason import annotate_failure_reason, exception_chain_summary  # noqa: E402
from scripts.native_slo_preflight import preflight_operation  # noqa: E402
from scripts.native_slo_reporting import (  # noqa: E402
    SloMeasurements,
    SloProgress,
    incomplete_slo_result,
    safe_failure_rate,
    slo_gates,
    slo_result,
    summarize_measurements,
)
from scripts.native_slo_session import AdapterSession, stop_native_resident  # noqa: E402

_DEFAULT_WARM_ITERATIONS = 2
_DEFAULT_COLD_ITERATIONS = 3
_DEFAULT_RECOVERY_ITERATIONS = 3
_MAX_READINESS_SAMPLES = 8
_INSTALLED_WHEEL_OWNERSHIP_CONTRACT = "installed_wheel_ownership_contract"

# Keep historical private imports available to contract tests and downstream tooling.
_safe_failure_rate = safe_failure_rate


def _installed_corpus(runtime: Path, expected_routes: int, *, activity: SloActivity | None = None) -> dict[str, int]:
    """Exercise the canonical all-harness installed ingress corpus."""

    with tempfile.TemporaryDirectory(prefix="hol-guard-installed-corpus-") as temporary:
        # Match scripts/native_slo_session.py:AdapterSession: macOS aliases must not register one workspace
        # twice and invalidate its acknowledged native policy on first ingress.
        root = Path(temporary).resolve()
        report: Mapping[str, object] | None = None
        try:
            candidate = _installed_hook_corpus(root, **({"activity": activity} if activity is not None else {}))
            if isinstance(candidate, Mapping):
                report = candidate
        finally:
            stopped = stop_native_resident(runtime, root / "hook-home")
            if activity is not None:
                activity.contained("installed_corpus", stopped.diagnostic)
        if report is None:
            raise RuntimeError("native_installed_slo_failed: installed all-harness corpus returned no aggregate")
        values_by_name: dict[str, object] = {}
        for name in (
            "route_count",
            "native_resident_decisions",
            "native_oneshot_decisions",
            "fail_safe_decisions",
            "python_semantic_decisions",
        ):
            if name not in report:
                raise RuntimeError(f"native_installed_slo_failed: installed corpus omitted {name}")
            values_by_name[name] = report[name]
        route_count = values_by_name["route_count"]
        resident = values_by_name["native_resident_decisions"]
        oneshot = values_by_name["native_oneshot_decisions"]
        fail_safe = values_by_name["fail_safe_decisions"]
        python_semantic = values_by_name["python_semantic_decisions"]
        values = (route_count, resident, oneshot, fail_safe, python_semantic)
        if not all(isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in values):
            raise RuntimeError("native_installed_slo_failed: installed corpus aggregate was invalid")
        route_count = cast(int, route_count)
        resident = cast(int, resident)
        oneshot = cast(int, oneshot)
        fail_safe = cast(int, fail_safe)
        python_semantic = cast(int, python_semantic)
        _require(route_count == expected_routes, "installed corpus did not cover every declared route")
        _require(resident == expected_routes, "installed corpus did not stay resident")
        _require(oneshot == 0 and fail_safe == 0 and python_semantic == 0, "installed corpus left the native route")
        return {
            "routes": route_count,
            "resident": resident,
            "oneshot": oneshot,
            "fail_safe": fail_safe,
            "python_semantic": python_semantic,
            "python_semantic_decisions": python_semantic,
        }


def _run_warm(
    session: AdapterSession,
    routes: tuple[tuple[str, str], ...],
    iterations: int,
    *,
    progress: SloProgress | None = None,
) -> list[Observation]:
    for harness, event in routes:
        if progress is None:
            session.observe(harness, event, "1k")
        else:
            _observe_with_progress(progress, session, harness, event, "1k", "warm_precondition")
    observations: list[Observation] = []
    for _ in range(iterations):
        for harness, event in routes:
            observations.append(
                session.observe(harness, event, "1k")
                if progress is None
                else _observe_with_progress(progress, session, harness, event, "1k", "warm")
            )
    return observations


def _run_sizes(
    session: AdapterSession,
    routes: tuple[tuple[str, str], ...],
    *,
    progress: SloProgress | None = None,
) -> list[Observation]:
    if progress is not None:
        progress.activate("sizes")
    post_routes = tuple((harness, event) for harness, event in routes if event == "PostToolUse")
    selected = post_routes or (routes[0],)
    large_payloads = source_payloads(session.workspace)
    observations: list[Observation] = []
    for size_class in SIZE_CLASSES[1:]:
        request_payload = large_payloads[size_class]
        for harness, event in selected:
            observations.append(
                session.observe(harness, event, size_class, request_payload)
                if progress is None
                else _observe_with_progress(
                    progress,
                    session,
                    harness,
                    event,
                    size_class,
                    f"size_{size_class}",
                    request_payload,
                )
            )
    return observations


def _measure_slo(
    runtime: Path,
    routes: tuple[tuple[str, str], ...],
    *,
    warm_iterations: int,
    cold_iterations: int,
    recovery_iterations: int,
    readiness_samples: int,
    include_capacity: bool,
    progress: SloProgress | None = None,
    activity: SloActivity | None = None,
) -> SloMeasurements:
    # Cold probes stop the session's resident before each one-shot call. Keep
    # them separate so this lifecycle exercise does not consume the bounded
    # restart budget used by warmup and recovery.
    cold_entered = False
    factory = activity.session if activity is not None else AdapterSession
    activity_args = {"activity": activity} if activity is not None else {}
    if progress is not None:
        progress.activate("cold")
    try:
        with factory(runtime) as cold_session:
            cold_entered = True
            cold = _run_cold(runtime, cold_session, cold_iterations, progress=progress, **activity_args)
    except Exception as error:
        if progress is not None and not cold_entered:
            progress.fail_request("cold")
            progress.record_failure(error, stage="cold")
        raise

    readiness_completed = False
    if progress is not None:
        progress.activate("readiness")
        progress.submit("readiness")
        progress.attempt("readiness")
    try:
        with factory(runtime) as session:
            readiness = [session.readiness_ms]
            readiness_completed = True
            if progress is not None:
                progress.complete("readiness")
            with (
                activity.background("warm", session.guard_home, session.workspace)
                if activity is not None
                else nullcontext()
            ):
                warm = _run_warm(session, routes, warm_iterations, progress=progress)
            with (
                activity.background("sizes", session.guard_home, session.workspace)
                if activity is not None
                else nullcontext()
            ):
                sizes = _run_sizes(session, routes, progress=progress)
            recovery_adapter: list[float] = []
            recovery_enclosing: list[float] = []
            recovery = _run_recovery(
                session,
                recovery_iterations,
                progress=progress,
                adapter_values=recovery_adapter,
                enclosing_values=recovery_enclosing,
                **activity_args,
            )
            warmup_harness, warmup_event = routes[0]
            _run_serialized_warmup(session, warmup_harness, warmup_event, progress=progress)

            def observe_capacity(harness: str, event: str, size_class: str, stage: str) -> Observation:
                if progress is None:
                    return session.observe(harness, event, size_class)
                return _observe_with_progress(
                    progress,
                    session,
                    harness,
                    event,
                    size_class,
                    stage,
                    fatal=False,
                    record_submission=False,
                    complete=stage != "capacity_prewarm",
                )

            with (
                activity.background("capacity", session.guard_home, session.workspace)
                if activity is not None
                else nullcontext()
            ):
                capacity = measure_capacity(
                    session,
                    routes,
                    include_capacity=include_capacity,
                    observer=observe_capacity if progress is not None else None,
                    on_submitted=progress.submit if progress is not None else None,
                    on_cancelled=progress.cancel if progress is not None else None,
                    on_deferred_complete=progress.complete if progress is not None else None,
                    on_deferred_failure=progress.fail_request if progress is not None else None,
                    progress=progress,
                )
    except Exception as error:
        if progress is not None and not readiness_completed:
            progress.fail_request("readiness")
            progress.record_failure(error, stage="readiness")
        raise
    if readiness_samples > 1:
        try:
            readiness.extend(
                _readiness_samples(
                    runtime,
                    readiness_samples - 1,
                    progress_submit=progress.submit if progress is not None else None,
                    progress_attempt=progress.attempt if progress is not None else None,
                    progress_complete=progress.complete if progress is not None else None,
                    **activity_args,
                )
            )
        except Exception as error:
            if progress is not None:
                progress.fail_request("readiness")
                progress.record_failure(error, stage="readiness")
            raise
    rss_peak = max(capacity.rss_peak, process_rss_bytes())
    return SloMeasurements(
        warm=warm,
        sizes=sizes,
        recovery=recovery,
        cold=cold,
        concurrent_16=capacity.concurrent_16,
        concurrent_64=capacity.concurrent_64,
        errors_16=capacity.errors_16,
        errors_64=capacity.errors_64,
        readiness=readiness,
        rss_baseline=capacity.rss_baseline,
        rss_peak=rss_peak,
        recovery_adapter=recovery_adapter,
        recovery_enclosing=recovery_enclosing,
    )


def run_slo(
    runtime: Path,
    *,
    warm_iterations: int,
    cold_iterations: int,
    recovery_iterations: int,
    readiness_samples: int,
    include_capacity: bool,
    progress: SloProgress | None = None,
    activity: SloActivity | None = None,
) -> dict[str, object]:
    progress = progress or SloProgress()
    progress.set_warm_iterations(warm_iterations)
    progress.configure_invocation(
        warm_iterations=warm_iterations,
        cold_iterations=cold_iterations,
        recovery_iterations=recovery_iterations,
        readiness_samples=readiness_samples,
        include_capacity=include_capacity,
    )
    with preflight_operation(progress, "cleanup"):
        _clear_proof_overrides()
    with preflight_operation(progress, "runtime"):
        runtime_summary = _runtime_summary(runtime)
    progress.runtime_summary = runtime_summary
    with preflight_operation(progress, "routes"):
        routes = route_matrix()
        progress.configure_routes(routes)
    progress.activate("installed_corpus")
    progress.submit("installed_corpus")
    progress.attempt("installed_corpus")
    try:
        installed_corpus = _installed_corpus(
            runtime, len(routes), **({"activity": activity} if activity is not None else {})
        )
    except Exception as error:
        progress.fail_request("installed_corpus")
        progress.record_failure(error, stage="installed_corpus")
        raise
    progress.complete("installed_corpus")
    progress.submit("installed_corpus_routes", len(routes))
    progress.attempt("installed_corpus_routes", len(routes))
    progress.complete("installed_corpus_routes", len(routes))
    progress.installed_corpus = installed_corpus
    measurements = _measure_slo(
        runtime,
        routes,
        warm_iterations=warm_iterations,
        cold_iterations=cold_iterations,
        recovery_iterations=recovery_iterations,
        readiness_samples=readiness_samples,
        include_capacity=include_capacity,
        progress=progress,
        **({"activity": activity} if activity is not None else {}),
    )
    summary = summarize_measurements(measurements)
    gates = slo_gates(
        measurements,
        summary,
        installed_corpus,
        len(routes),
        include_capacity=include_capacity,
    )
    return slo_result(
        runtime_summary,
        routes,
        installed_corpus,
        measurements,
        summary,
        gates,
        corpus_origin=_INSTALLED_WHEEL_OWNERSHIP_CONTRACT,
        progress=progress,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--warm-iterations", type=int, default=_DEFAULT_WARM_ITERATIONS)
    parser.add_argument("--cold-iterations", type=int, default=_DEFAULT_COLD_ITERATIONS)
    parser.add_argument("--recovery-iterations", type=int, default=_DEFAULT_RECOVERY_ITERATIONS)
    parser.add_argument("--readiness-samples", type=int, default=3)
    parser.add_argument("--skip-capacity", action="store_true")
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    if args.warm_iterations <= 0 or args.cold_iterations <= 0 or args.recovery_iterations <= 0:
        parser.error("iteration counts must be positive")
    if not 1 <= args.readiness_samples <= _MAX_READINESS_SAMPLES:
        parser.error("readiness samples must be between one and eight")
    progress = SloProgress()
    progress.set_warm_iterations(args.warm_iterations)
    progress.configure_invocation(
        warm_iterations=args.warm_iterations,
        cold_iterations=args.cold_iterations,
        recovery_iterations=args.recovery_iterations,
        readiness_samples=args.readiness_samples,
        include_capacity=not args.skip_capacity,
    )
    execution_failed = False
    try:
        with preflight_operation(progress, "runtime_input"):
            runtime = args.runtime.expanduser().resolve(strict=True)
            _require(runtime.is_file() and not args.runtime.is_symlink(), "runtime must be a regular non-symlink file")
        result = run_slo(
            runtime,
            warm_iterations=args.warm_iterations,
            cold_iterations=args.cold_iterations,
            recovery_iterations=args.recovery_iterations,
            readiness_samples=args.readiness_samples,
            include_capacity=not args.skip_capacity,
            progress=progress,
        )
    except Exception as error:
        execution_failed = True
        progress.record_failure(error, stage="unknown", labels={})
        result = incomplete_slo_result(progress, include_capacity=not args.skip_capacity)
        reason = annotate_failure_reason(result, error)
        detail = f" ({reason})" if reason else ""
        cause = exception_chain_summary(error)
        print(
            f"native_installed_slo_failed: benchmark aborted{detail}; cause {cause}; aggregate report is available",
            file=sys.stderr,
        )
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.json is not None:
        try:
            args.json.write_text(rendered + "\n", encoding="utf-8")
        except Exception as error:
            execution_failed = True
            progress.record_failure(error, stage="report")
            result = incomplete_slo_result(progress, include_capacity=not args.skip_capacity)
            rendered = json.dumps(result, indent=2, sort_keys=True)
            print("native_installed_slo_failed: aggregate report could not be exported", file=sys.stderr)
    print(rendered)
    if execution_failed:
        return 1
    return 0 if not args.enforce or result.get("passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())

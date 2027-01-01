"""Answer a ``hol-guard hook`` call through the daemon's native review path."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from contextlib import suppress
from copy import deepcopy
from pathlib import Path
from typing import Any, TextIO

from ..harness_context import HarnessContext
from ..hook_review.hook_fail_closed import (
    CLI_BRIDGE_OUTAGE,
    CLI_FAILURE_DELIVERY,
    OFFLINE_AVAILABILITY,
    fail_closed_event_kind,
    fail_closed_response,
    offline_document_delivery,
)
from ..hook_review.hook_worker import HookWorker
from ..hook_review.hook_worker_unavailable import structured_outage_overlay
from ..native_harness_client import canonical_harness as adapter_harness
from ..native_hook_availability import (
    availability_harness_response,
    canonical_harness,
    canonical_hook_event_name,
    projected_value,
)
from ..native_hook_direct import DIRECT_ANSWER_SECONDS, direct_response, native_hook_direct
from ..native_hook_render import (
    native_cli_hook_emit,
    native_render_cli,
)
from ..native_payload_facts import (
    HOOK_EXECUTION_ENVIRONMENT_KEY,
    CliAdmission,
    native_cli_hook_admission,
    unverified_environment,
)
from ..resident_evidence_client import ResidentEvidenceClient
from ..resident_evidence_edge import PostToolEvidenceAttempt
from ..runtime_health.diagnostics import DaemonDiagnostics
from ..store import GuardStore

_DIAGNOSTIC_DRAIN_TIMEOUT_SECONDS = 0.25

# What writing a finished answer is allowed to take when the review itself has
# already used the hook's whole budget.
_CLI_WORKER = OFFLINE_AVAILABILITY["cli_worker"]
_DELIVERY_BUDGET_SECONDS = _CLI_WORKER["delivery_seconds"]


def _delivery_deadline(deadline: float | None) -> float | None:
    """The budget the resident gets for writing an answer Guard already gave.

    ``deadline`` bounds the review, and the review is over by the time this
    runs. A review that used all of it would leave the renderer nothing, and
    the decided verdict - an allow as readily as a block - would be thrown
    away for a fail-closed document. Writing the answer therefore keeps a
    small floor of its own; a deadline with more than that left is unchanged.
    """

    if deadline is None:
        return None
    return max(deadline, time.monotonic() + _DELIVERY_BUDGET_SECONDS)


def outage_stderr_failure(event_name: str) -> tuple[str, str, int]:
    message, code = CLI_FAILURE_DELIVERY["stderr"][fail_closed_event_kind(event_name)]
    return "", message, code


def _bridge_hook_output(
    canonical: str,
    response: dict[str, Any],
    *,
    event_name: str,
    guard_home: Path | None,
    deadline: float | None,
) -> tuple[str, str, int]:
    """Ask Rust for CLI output, with a bounded mixed-version adapter.

    The resident owns event posture and output selection. The adapter accepts
    only a typed Rust document and keeps the old resident's passive ``{}``
    shape quiet while that resident remains in circulation.
    """

    rendered = native_cli_hook_emit(
        canonical,
        response,
        event_name=event_name,
        guard_home=guard_home,
        deadline=deadline,
        document=True,
        deliver_failure=True,
    )
    if rendered is not None:
        stdout, stderr, exit_code = rendered.get("stdout"), rendered.get("stderr"), rendered.get("exit_code")
        if "stderr" not in rendered and isinstance(rendered.get("policy_action"), str):
            # Earlier residents printed an empty document for passive events.
            if not response and stdout == "{}" and offline_document_delivery(canonical, event_name, response) is None:
                return "", "", 0
            stderr = ""
        if (
            isinstance(stdout, str)
            and isinstance(stderr, str)
            and isinstance(exit_code, int)
            and not isinstance(exit_code, bool)
        ):
            return stdout, stderr, exit_code
    # An unavailable or earlier resident still needs the fixed outage
    # adapter. Keep the one delivery deadline set by emit_hook_review.
    mode = CLI_BRIDGE_OUTAGE.get(canonical)
    if mode is None:
        code = offline_document_delivery(canonical, event_name, response)
        if code is None:
            return "", "", 0
        fallback = fail_closed_response(canonical, event_name, guard_home=guard_home, deadline=deadline)
        return json.dumps(fallback, ensure_ascii=True, separators=(",", ":")), "", code
    from ..native_runner_authority import native_runner_authority

    args = {"harness": canonical, "event_name": event_name, **CLI_FAILURE_DELIVERY["requests"][mode]}
    with suppress(Exception):
        answer = native_runner_authority("hook_failure", args, deadline_monotonic=deadline)
        stdout = answer.get("document")
        stderr = answer.get("stderr") if "stderr" in args else ""
        code = answer.get("exit_code")
        if isinstance(stdout, str) and isinstance(stderr, str) and type(code) is int:
            return stdout, stderr, code
    return outage_stderr_failure(event_name)


def _record_native_hook_exception(guard_home: Path, *, harness: str, event_name: str) -> None:
    """Write the swallowed hook exception to Guard's own log.

    The fail-closed response deliberately carries no detail: it travels the
    harness wire and would leak local paths. Without this the operator sees a
    deny with no stderr, no reason beyond the generic message, and nothing in
    any log to explain it. Diagnostics never change the returned verdict, so
    every failure here is suppressed. Call this from inside the ``except``
    block, where ``sys.exc_info()`` still holds the exception.
    """

    with suppress(Exception):
        diagnostics = DaemonDiagnostics(guard_home)
        try:
            diagnostics.record_exception(
                _CLI_WORKER["exception"],
                detail=f"harness={harness} event={event_name}",
            )
        finally:
            diagnostics.close(timeout_seconds=_DIAGNOSTIC_DRAIN_TIMEOUT_SECONDS)


def _unavailable_cli_response(
    harness: str,
    event_name: str,
    reason_code: str,
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    return availability_harness_response(
        harness=harness,
        event_name=event_name,
        reason_code=reason_code,
        reason=_CLI_WORKER["reason"],
        missing_worker=True,
        guard_home=guard_home,
        deadline=deadline,
    )


def try_native_hook_authority(
    *,
    payload: dict[str, object],
    harness: str,
    home_dir: Path,
    guard_home: Path,
    workspace: Path | None,
    store: GuardStore,
    deadline: float | None = None,
    event_name: str | None = None,
    trace: dict[str, object] | None = None,
    lane_wait_seconds: float = 0.0,
    direct_answer_seconds: float = DIRECT_ANSWER_SECONDS,
) -> dict[str, Any]:
    """Run the Rust CLI lane with one evidence attempt across the handoff."""
    from time import monotonic as driver_clock

    from ..native_hook_direct import _DRIVER
    from ..native_runtime import native_runtime_status
    from ..native_stdio import NestedExchange, driver_path, exchange

    worker: HookWorker | None = None
    evidence = PostToolEvidenceAttempt()
    direct: dict[str, object] | None = None
    rendered: dict[str, object] | None = None
    direct_uncertain = False
    asked: float | None = None
    started = time.monotonic()
    budget = None if deadline is None else deadline - started

    def lost_reply() -> None:
        nonlocal direct_uncertain
        direct_uncertain = True

    def asking() -> None:
        nonlocal asked
        asked = time.monotonic()

    def ask(step: dict[str, Any], nested: NestedExchange) -> dict[str, object]:
        nonlocal direct, rendered, asked, deadline
        if step["delay"]:
            time.sleep(step["delay"])
            if budget is not None:
                deadline = time.monotonic() + budget
        asked = None
        direct = native_hook_direct(
            on_uncertain=lost_reply,
            post_tool_evidence=evidence,
            harness=harness,
            guard_home=guard_home,
            payload=payload,
            workspace=workspace,
            home_dir=home_dir,
            deadline=deadline,
            answer_seconds=step["answer"],
            on_ask=asking,
            nested=nested,
        )
        now = time.monotonic()
        rendered = direct_response(direct)
        row = direct or {}
        return {
            "ok": True,
            "elapsed": now - started,
            "asked": None if asked is None else now - asked,
            "uncertain": direct_uncertain,
            "rendered": rendered is not None,
            "outcome": row.get("outcome"),
            "reason": row.get("reason"),
            "route": row.get("worker_route"),
        }

    try:
        probe = driver_clock() + (60.0 if budget is None else max(0.0, budget))
        limit = probe + lane_wait_seconds + max(0.0, direct_answer_seconds - DIRECT_ANSWER_SECONDS)
        path = (
            driver_path(_DRIVER, probe, native_runtime_status(deadline_monotonic=probe))
            if budget is None or budget > 0
            else None
        )
        decision: Any = {}
        if path is not None:
            decision = exchange(
                path,
                limit,
                _DRIVER,
                {"cli": {"answer": direct_answer_seconds, "wait": lane_wait_seconds}},
                lambda _: None,
                nested_responder=ask,
                propagate_callback_errors=True,
            )
            if not isinstance(decision, dict):
                raise RuntimeError("native_hook_worker_unavailable")
        if decision.get("render") is True and rendered is not None and direct is not None:
            return rendered
        if deadline is not None:
            deadline += decision.get("restore", 0.0)
        if trace is not None and isinstance(decision.get("trace"), str):
            trace["direct_defer"] = decision["trace"]
        worker = HookWorker(store=store, activity_writer=ResidentEvidenceClient(store=store))
        return worker.review_http_payload(
            payload=payload,
            params={},
            default_harness=harness,
            home_dir=home_dir,
            guard_home=guard_home,
            workspace=workspace,
            deadline=deadline,
            event_name=event_name,
            worker_route=decision.get("route"),
            direct_uncertain=direct_uncertain,
            post_tool_evidence=evidence,
        )
    except Exception as error:
        event_name = event_name or canonical_hook_event_name(payload, guard_home=guard_home, deadline=deadline)
        _record_native_hook_exception(
            guard_home,
            harness=harness,
            event_name=event_name,
        )
        _log_worker_exception(error, harness=harness)
        if worker is not None:
            params = {"event_name": event_name}
            if workspace is not None:
                params["workspace"] = str(workspace)
            with suppress(OSError, RuntimeError, TypeError, ValueError):
                outage = native_render_cli(
                    _CLI_WORKER["failure_render"], harness, params, guard_home=guard_home, deadline=deadline
                )
                if (
                    outage
                    and outage[0] == "document"
                    and isinstance(outage[1], dict)
                    and (deadline is None or time.monotonic() < deadline)
                ):
                    return outage[1]
            legacy = _CLI_WORKER["legacy"].get(event_name, {}).get(canonical_harness(harness))
            if legacy is not None:
                overlay = structured_outage_overlay(
                    harness=harness,
                    event_name=event_name,
                    guard_home=guard_home,
                    workspace=workspace,
                    deadline=deadline,
                )
                index = projected_value(
                    _CLI_WORKER["legacy_route"],
                    {},
                    {"$restricted": bool(overlay), "$current": deadline is None or time.monotonic() < deadline},
                )
                return deepcopy(legacy[index])
        return _unavailable_cli_response(
            harness,
            event_name,
            _CLI_WORKER["exception"],
            guard_home=guard_home,
            deadline=deadline,
        )
    finally:
        if worker is not None:
            close = getattr(worker, "close", None)
            if callable(close):
                close()


def _log_worker_exception(error: BaseException, *, harness: str) -> None:
    """Point the operator at the Guard log before denying.

    The harness wire document is a fixed deny that deliberately carries no
    detail. The full exception and traceback go to Guard's own log through
    ``_record_native_hook_exception``; this line only names the failure class
    so the operator knows where to look. Hook stderr can reach the harness, so
    no exception message, traceback, path or payload-derived value is logged
    here, and a failing log handler never changes the returned verdict.
    """

    with suppress(Exception):
        logging.getLogger(__name__).warning(
            "HOL Guard native hook authority failed for %s (%s); details are in the Guard daemon log",
            harness,
            type(error).__name__,
        )


def emit_hook_review(
    harness: str,
    response: dict[str, Any],
    *,
    event_name: str,
    guard_home: Path | None = None,
    output_stream: TextIO | None = None,
    deadline: float | None = None,
) -> int:
    """Write a reviewed hook's answer and return the harness's exit code.

    ``deadline`` is the hook's absolute ``time.monotonic()`` budget; reading
    the answer in the resident gets only what the review left.
    """

    # An unknown name keeps its own spelling.
    with suppress(ValueError):
        harness = adapter_harness(harness)
    stdout, stderr, exit_code = _bridge_hook_output(
        harness, response, event_name=event_name, guard_home=guard_home, deadline=_delivery_deadline(deadline)
    )
    stream = output_stream or sys.stdout
    if stdout:
        # This channel delivers the signed approval link to the operator.
        _ = stream.write(stdout + "\n")  # codeql[py/clear-text-logging-sensitive-data]
    if stderr:
        with suppress(OSError, ValueError):
            print(stderr, file=sys.stderr)
    return exit_code


def route_native_hook(
    args: argparse.Namespace,
    *,
    context: HarnessContext,
    payload: dict[str, object],
    runtime_workspace: Path | None,
    store: GuardStore,
    output_stream: TextIO | None = None,
    admission: CliAdmission | None = None,
    started_at: float | None = None,
) -> int:
    """Review a hook through the daemon's review path and emit its result.

    Every hook result is native or fail-safe; there is no Python semantic
    fallback, and the answer is the one the daemon gives the same request.
    """

    deadline: float | None = None
    event_name: str | None = None
    try:
        capture_environment = HOOK_EXECUTION_ENVIRONMENT_KEY not in payload
        if admission is None:
            admission = native_cli_hook_admission(
                payload,
                started_at=time.monotonic() if started_at is None else started_at,
                capture_environment=capture_environment,
            )
        event_name, deadline, environment, workspace, _resolved_harness = admission
        response = None
        if time.monotonic() < deadline:
            payload = dict(payload)
            # Capture the caller's context from the shell the command would run in.
            if capture_environment:
                payload[HOOK_EXECUTION_ENVIRONMENT_KEY] = (
                    environment if environment is not None else unverified_environment()
                )
            response = try_native_hook_authority(
                payload=payload,
                harness=args.harness,
                home_dir=context.home_dir,
                guard_home=context.guard_home,
                workspace=runtime_workspace or workspace,
                store=store,
                deadline=deadline,
                event_name=event_name,
            )
        if not isinstance(response, dict):
            event_name = event_name or canonical_hook_event_name(
                payload, guard_home=context.guard_home, deadline=deadline
            )
            response = _unavailable_cli_response(
                args.harness,
                event_name,
                _CLI_WORKER["unavailable"],
                guard_home=context.guard_home,
                deadline=deadline,
            )
        event_name = event_name or canonical_hook_event_name(payload, guard_home=context.guard_home, deadline=deadline)
        return emit_hook_review(
            args.harness,
            response,
            event_name=event_name,
            guard_home=context.guard_home,
            output_stream=output_stream,
            deadline=deadline,
        )
    except Exception as error:
        event_name = event_name or canonical_hook_event_name(payload, guard_home=context.guard_home, deadline=deadline)
        _record_native_hook_exception(context.guard_home, harness=args.harness, event_name=event_name)
        _log_worker_exception(error, harness=args.harness)
        response = _unavailable_cli_response(
            args.harness,
            event_name,
            _CLI_WORKER["exception"],
            guard_home=context.guard_home,
            deadline=deadline,
        )
        return emit_hook_review(
            args.harness,
            response,
            event_name=event_name,
            guard_home=context.guard_home,
            output_stream=output_stream,
            deadline=deadline,
        )

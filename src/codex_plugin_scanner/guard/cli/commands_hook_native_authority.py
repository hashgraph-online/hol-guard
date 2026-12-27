"""Answer a ``hol-guard hook`` call through the daemon's native review path."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from contextlib import suppress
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
from ..native_hook_availability import (
    availability_harness_response,
    canonical_hook_event_name,
)
from ..native_hook_direct import DIRECT_ANSWER_SECONDS, direct_response, native_hook_direct
from ..native_hook_edge_envelope import completed_harness_response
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
from .commands_support_runtime_resolution import _canonical_harness_name

_DIAGNOSTIC_DRAIN_TIMEOUT_SECONDS = 0.25

# What writing a finished answer is allowed to take when the review itself has
# already used the hook's whole budget.
_CLI_WORKER = OFFLINE_AVAILABILITY["cli_worker"]
_DELIVERY_BUDGET_SECONDS = _CLI_WORKER["delivery_seconds"]


# What a direct lane that is being bound again answers. The daemon publishes the
# acknowledgement these wait for, so the same question asked a moment later is
# answered. A lane bound without a home answers that its binding is incomplete
# and never opens, so that answer is not waited for.
_LANE_REOPENING = frozenset(
    {
        "direct_lane_ack_expired",
        "direct_lane_ack_mismatch",
        "direct_lane_ack_missing",
        "direct_lane_snapshot_unavailable",
        "direct_lane_unbound",
    }
)
_LANE_PAUSE_SECONDS = 0.25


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
    return "", message.replace("$reason", CLI_FAILURE_DELIVERY["runtime_missing"]), code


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
    destination_checked: bool = False,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    reason = _CLI_WORKER["reason"]
    response = availability_harness_response(
        harness=harness,
        event_name=event_name,
        reason_code=reason_code,
        reason=reason,
        missing_worker=not destination_checked,
        guard_home=guard_home,
        deadline=deadline,
    )
    expired = deadline is not None and time.monotonic() >= deadline
    if _CLI_WORKER["destination"][int(destination_checked)][int(expired)] == "restrict":
        return fail_closed_response(harness, event_name, reason=reason, reason_code=reason_code, missing_worker=True)
    return response


def _lane_reopening(direct: dict[str, object] | None) -> bool:
    return isinstance(direct, dict) and direct.get("outcome") == "defer" and direct.get("reason") in _LANE_REOPENING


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
    """Review one hook with the same fail-closed worker the daemon uses.

    ``trace`` receives the direct lane's defer code, for a caller that reports
    why an answer took the worker route.

    ``lane_wait_seconds`` is how long a caller outside the hook's clock asks a
    direct lane that is reopening again before it starts a worker. The worker
    publishes a policy snapshot of its own, which withdraws the acknowledgement
    every other command is waiting for. The wait comes on top of ``deadline``,
    so the worker keeps its whole budget.

    ``direct_answer_seconds`` is how long the direct lane gets for one answer.
    Time past the hook's own share is not taken from the worker either.

    Rust's direct lane answers settled requests without starting a short-lived
    Python worker. Deferred reviews keep the worker route because it owns the
    approval queue and readiness recovery that Rust intentionally returns to
    the daemon.
    """
    worker: HookWorker | None = None
    direct_uncertain = False
    asked: float | None = None
    evidence = PostToolEvidenceAttempt()

    def lost_reply() -> None:
        nonlocal direct_uncertain
        direct_uncertain = True

    def asking() -> None:
        nonlocal asked
        asked = time.monotonic()

    try:
        started = time.monotonic()
        budget = None if deadline is None else deadline - started
        while True:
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
                answer_seconds=direct_answer_seconds,
                on_ask=asking,
            )
            waited = time.monotonic() - started
            # A request that may have reached the store is never sent again here.
            if direct_uncertain or waited >= lane_wait_seconds or not _lane_reopening(direct):
                break
            time.sleep(_LANE_PAUSE_SECONDS)
            if budget is not None:
                deadline = time.monotonic() + budget
        rendered = direct_response(direct)
        if rendered is not None and direct is not None:
            return completed_harness_response(rendered, direct, deadline)
        if deadline is not None and asked is not None:
            # Nothing for a hook, whose deadline is the harness's own.
            extra = direct_answer_seconds - DIRECT_ANSWER_SECONDS
            deadline += max(0.0, min(extra, time.monotonic() - asked - DIRECT_ANSWER_SECONDS))
        if trace is not None and isinstance(direct, dict) and isinstance(direct.get("reason"), str):
            trace["direct_defer"] = direct["reason"]
        # Short-lived CLI hooks publish and await the resident-ACKed policy
        # snapshot themselves. Deferred direct answers use the established
        # worker path, which preserves approval and readiness invariants.
        worker = HookWorker(
            store=store,
            activity_writer=ResidentEvidenceClient(store=store),
        )
        worker_route = direct.get("worker_route") if isinstance(direct, dict) else None
        return worker.review_http_payload(
            payload=payload,
            params={},
            default_harness=harness,
            home_dir=home_dir,
            guard_home=guard_home,
            workspace=workspace,
            deadline=deadline,
            event_name=event_name,
            worker_route=worker_route if isinstance(worker_route, str) else None,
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
        checked = False
        for attempt in _CLI_WORKER["failure_attempts"][int(worker is not None)]:
            if attempt == "fallback":
                break
            if attempt == "structured_outage":
                checked = not structured_outage_overlay(
                    harness=harness,
                    event_name=event_name,
                    guard_home=guard_home,
                    workspace=workspace,
                    deadline=deadline,
                )
                continue
            params = {"event_name": event_name}
            if workspace is not None:
                params["workspace"] = str(workspace)
            with suppress(OSError, RuntimeError, TypeError, ValueError):
                rendered = native_render_cli(attempt, harness, params, guard_home=guard_home, deadline=deadline)
                if (
                    rendered
                    and rendered[0] == "document"
                    and isinstance(rendered[1], dict)
                    and (deadline is None or time.monotonic() < deadline)
                ):
                    return rendered[1]
        return _unavailable_cli_response(
            harness,
            event_name,
            _CLI_WORKER["exception"],
            destination_checked=checked,
            guard_home=guard_home,
            deadline=deadline,
        )
    finally:
        if worker is not None:
            close = getattr(worker, "close", None)
            if callable(close):
                close()
        # The writer belongs to the resident, not to this process, so a
        # one-shot hook never stops it: the records it handed over are
        # persisted after this process exits, and stopping the writer here
        # would drain and drop one the next hook would have to rebuild.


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

    canonical = _canonical_harness_name(harness)
    stdout, stderr, exit_code = _bridge_hook_output(
        canonical, response, event_name=event_name, guard_home=guard_home, deadline=_delivery_deadline(deadline)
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

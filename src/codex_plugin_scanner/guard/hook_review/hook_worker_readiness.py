"""Bounded workspace admission after native publication acknowledgement."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from uuid import uuid4

from ..mdm.runtime_request import runtime_answer
from ..native_execution import _resident_request
from ..native_policy_snapshot_constants import POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS
from ..native_policy_snapshot_resident_recovery import (
    RESIDENT_FAIL_FAST_STREAK,
    RESIDENT_NUDGE_MIN_INTERVAL_SECONDS,
    is_resident_class_error,
)
from ..native_runtime import NativeRuntimeStatus, native_runtime_status

if TYPE_CHECKING:
    from .hook_worker import HookWorker


def _resident_streak(publisher: Any) -> int:
    reader = getattr(publisher, "resident_failure_streak", None)
    streak = reader() if callable(reader) else 0
    return streak if isinstance(streak, int) else 0


def _native_wait_for_ack(
    publisher: Any,
    last_error: object,
    resident_failure_streak: int,
    deadline: float,
) -> bool | None:
    """Ask Rust whether this publisher state merits another ACK attempt.

    The publisher remains Python-owned transport. Rust owns the bounded error
    classification so the hook worker does not duplicate the daemon's policy
    admission rules. ``None`` keeps older residents on the compatibility path.
    """

    guard_home = getattr(publisher, "guard_home", None)
    if not isinstance(guard_home, Path):
        return None
    probe_started = time.monotonic()
    probe_deadline = min(deadline, probe_started + 0.1)
    resident_deadline = min(probe_deadline, probe_started + 0.05)
    request_id = f"hook-policy-admission-{uuid4().hex}"
    request: dict[str, object] = {
        "schema": "guard-hook-policy-admission-request.v1",
        "request_id": request_id,
        "resident_failure_streak": resident_failure_streak,
    }
    if isinstance(last_error, str):
        request["last_error"] = last_error
    try:
        status_reader = getattr(publisher, "current_runtime_status", None)
        status = cast(NativeRuntimeStatus | None, status_reader() if callable(status_reader) else None)
        if status is None:
            status = native_runtime_status(deadline_monotonic=resident_deadline)
        timeout_seconds = resident_deadline - time.monotonic()
        if timeout_seconds > 0:
            response = _resident_request(
                operation="hook_policy_admission",
                request=request,
                guard_home=guard_home,
                timeout_seconds=timeout_seconds,
                required_feature="hook-policy-admission-v1",
                response_schema="guard-hook-policy-admission-result.v1",
                record_resilience=False,
                diagnostic=True,
                status=status,
            )
            result = response.get("result") if response is not None else None
            if isinstance(result, dict) and result.get("request_id") == request_id:
                wait_for_ack = result.get("wait_for_ack")
                if isinstance(wait_for_ack, bool):
                    return wait_for_ack
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    try:
        response = runtime_answer(
            "hook-policy-admission-v1",
            "hook-policy-admission",
            request,
            output_limit=64 * 1024,
            deadline=min(probe_deadline, time.monotonic() + 0.05),
        )
        result = response.get("result") if isinstance(response, dict) else None
        if isinstance(result, dict) and result.get("request_id") == request_id:
            wait_for_ack = result.get("wait_for_ack")
            if isinstance(wait_for_ack, bool):
                return wait_for_ack
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    return None


def _wait_nudging_publisher(
    publisher: Any,
    wait_until_ready: Any,
    deadline: float,
    *,
    workspace: Path | None,
    pending: bool,
) -> None:
    """Wait for the ACK while pulling the publisher's next attempt forward.

    The publisher backs off between failed attempts for up to five seconds,
    longer than a hook can wait, so a bare wait would sit out the whole budget
    on a resident that has already come back. Waiting in short slices and
    nudging between them lets the first attempt after recovery decide the hook.
    The wait ends once the failures repeat: a resident that stays down answers
    the next hook fast with advice rather than costing it the whole deadline.
    """

    nudge = publisher.nudge_retry
    while True:
        # A retired publisher returns immediately from wait_until_ready. Do
        # not spin on its closed state for the remainder of the hook budget.
        if getattr(publisher, "closed", False) is True:
            return
        _ = nudge()
        slice_deadline = min(deadline, time.monotonic() + RESIDENT_NUDGE_MIN_INTERVAL_SECONDS)
        ready = wait_until_ready(slice_deadline, workspace=workspace) if pending else wait_until_ready(slice_deadline)
        if ready or time.monotonic() >= deadline:
            return
        if getattr(publisher, "closed", False) is True:
            return
        last_error = getattr(publisher, "last_error", None)
        native_wait = _native_wait_for_ack(
            publisher,
            last_error,
            _resident_streak(publisher),
            deadline,
        )
        if native_wait is False:
            return
        if native_wait is True:
            continue
        if last_error in POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS:
            return
        if is_resident_class_error(last_error) and _resident_streak(publisher) >= RESIDENT_FAIL_FAST_STREAK:
            return


def _wait_for_workspace_publication(
    worker: HookWorker,
    workspace: Path | None,
    *,
    deadline: float | None,
    now: float,
) -> bool:
    """Wait on the publisher's condition and report current ACK coverage."""

    from . import hook_worker as owner

    workspace_pending = getattr(worker.policy_snapshot_publisher, "workspace_policy_pending", None)
    admissible_without_overlay = getattr(worker.policy_snapshot_publisher, "workspace_admissible_without_overlay", None)
    covered = False
    if worker._publish_native_policy:
        readiness_deadline = now + owner._NATIVE_POLICY_READY_TIMEOUT_SECONDS
        if deadline is not None:
            readiness_deadline = min(readiness_deadline, deadline)
        register_workspace = getattr(worker.policy_snapshot_publisher, "register_workspace", None)
        if callable(register_workspace):
            _ = register_workspace(workspace, deadline=readiness_deadline)
        worker.policy_snapshot_publisher.start()
        wait_until_ready = getattr(worker.policy_snapshot_publisher, "wait_until_ready", None)
        last_error = getattr(worker.policy_snapshot_publisher, "last_error", None)
        # A replacement resident can serve persisted policy before the
        # publisher confirms its new generation. Its restart-budget
        # lock can also be briefly held by a concurrent native client.
        # Await the fresh ACK within the existing deadline; unrelated
        # publication errors still fail immediately.
        # A resident that stopped answering recovers on the same terms, so it
        # is waited for too, until its failures repeat (see _wait_nudging_publisher).
        no_publication_error = last_error is None or (isinstance(last_error, str) and not last_error.strip())
        native_wait = (
            None
            if no_publication_error
            else _native_wait_for_ack(
                worker.policy_snapshot_publisher,
                last_error,
                _resident_streak(worker.policy_snapshot_publisher),
                readiness_deadline,
            )
        )
        # A file-less directory adds no overlay, so the current ACK already
        # carries its policy unless an unsettled ancestor overlay is about to
        # join it. Hooks right after `cd` into it need not wait for a publish.
        covered = bool(
            callable(admissible_without_overlay) and admissible_without_overlay(workspace, deadline=readiness_deadline)
        )
        # If neither the resident nor the bundled runtime can answer, retain
        # the bounded legacy compatibility posture for older installations.
        transient_publication_error = isinstance(last_error, str) and (
            last_error in owner._TRANSIENT_RESIDENT_PUBLICATION_ERRORS
            or (
                is_resident_class_error(last_error)
                and _resident_streak(worker.policy_snapshot_publisher) < RESIDENT_FAIL_FAST_STREAK
            )
        )
        resident_failure_streak = _resident_streak(worker.policy_snapshot_publisher)
        native_admission_unavailable = native_wait is None
        # A timed-out resident with no recorded failure has already had both
        # Rust admission transports decline to answer. Do not recreate the
        # transient-error policy in Python for that undecidable state.
        if native_admission_unavailable and last_error == "native_client_timed_out" and resident_failure_streak == 0:
            should_wait = False
        else:
            should_wait = (
                native_wait if native_wait is not None else (transient_publication_error or no_publication_error)
            )
        if callable(wait_until_ready) and should_wait:
            pending = not covered and callable(workspace_pending) and bool(workspace_pending(workspace))
            if callable(getattr(worker.policy_snapshot_publisher, "nudge_retry", None)):
                _wait_nudging_publisher(
                    worker.policy_snapshot_publisher,
                    wait_until_ready,
                    readiness_deadline,
                    workspace=workspace,
                    pending=pending,
                )
            elif pending:
                _ = wait_until_ready(readiness_deadline, workspace=workspace)
            else:
                _ = wait_until_ready(readiness_deadline)
        elif callable(getattr(worker.policy_snapshot_publisher, "nudge_retry", None)):
            # Failing fast: still ask for one more attempt, so the next hook
            # finds the resident back if it recovered in the meantime.
            _ = worker.policy_snapshot_publisher.nudge_retry()
    return covered


def _overlay_pending(worker: HookWorker, workspace: Path | None) -> bool:
    if not worker._publish_native_policy:
        return False
    pending = getattr(worker.policy_snapshot_publisher, "workspace_policy_pending", None)
    return bool(callable(pending) and pending(workspace))


def _publication_binding(
    worker: HookWorker, workspace: Path | None, *, for_readiness: bool
) -> dict[str, object] | None:
    from . import hook_worker as owner

    current_snapshot_binding = getattr(worker.policy_snapshot_publisher, "current_snapshot_binding", None)
    current_readiness_binding = (
        getattr(worker.policy_snapshot_publisher, "current_workspace_readiness_binding", None)
        if for_readiness and worker._publish_native_policy
        else None
    )
    if callable(current_readiness_binding):
        snapshot = current_readiness_binding(workspace)
        if isinstance(snapshot, dict):
            return snapshot
    elif callable(current_snapshot_binding):
        snapshot = current_snapshot_binding()
        if isinstance(snapshot, dict):
            return snapshot
    current_snapshot = getattr(worker.policy_snapshot_publisher, "current_snapshot", None)
    if callable(current_snapshot):
        snapshot = current_snapshot()
        if isinstance(snapshot, dict):
            return snapshot
    if worker._publish_native_policy:
        return None
    return owner.acked_snapshot_binding_for_store(worker.store)


def prepare_workspace_policy(
    worker: HookWorker,
    workspace: Path | None = None,
    *,
    deadline: float | None = None,
    now: float,
    for_readiness: bool = False,
) -> dict[str, object] | None:
    """Prepare an ACKed workspace policy for direct Python callers."""

    covered = _wait_for_workspace_publication(worker, workspace, deadline=deadline, now=now)
    if not covered and _overlay_pending(worker, workspace):
        return None
    return _publication_binding(worker, workspace, for_readiness=for_readiness)


def workspace_readiness_facts(
    worker: HookWorker,
    workspace: Path,
    *,
    deadline: float,
    now: float,
    include_proof: bool,
) -> dict[str, object]:
    """Return publisher observations for the native daemon's readiness decision."""

    covered = _wait_for_workspace_publication(worker, workspace, deadline=deadline, now=now)
    return _readiness_observation(worker, workspace, covered=covered, include_proof=include_proof)


def workspace_readiness_step(
    worker: HookWorker,
    workspace: Path | None,
    step: object,
    *,
    deadline: float,
    include_proof: bool,
    allow_late_ready: bool = False,
    registration_probe: object = None,
    registration: object = None,
) -> dict[str, object]:
    """Execute one registration or condition wait requested by the Rust edge."""

    if not isinstance(step, dict) or (not allow_late_ready and time.monotonic() >= deadline):
        return {}
    action = step.get("action")
    wait_ms = step.get("wait_ms")
    if action == "begin":
        if set(step) != {"action"}:
            return {}
    elif (
        action not in ("wait", "retry")
        or set(step) != {"action", "wait_ms"}
        or type(wait_ms) is not int
        or not 0 < wait_ms <= 25_000
    ):
        return {}

    publisher = worker.policy_snapshot_publisher
    wait = getattr(publisher, "wait_until_ready", None)
    nudge = getattr(publisher, "nudge_retry", None)
    covered = False
    registration_result: dict[str, object] = {}
    registration_required = False
    publishing = worker._publish_native_policy
    if publishing and getattr(publisher, "closed", False) is not True and time.monotonic() < deadline:
        read_receipt = getattr(publisher, "workspace_registration_receipt", None)
        # A daemon that has not restarted after an upgrade still sends the
        # earlier request shape, which registered the workspace on every step.
        read_receipt = read_receipt if registration is not None and workspace is not None else None
        register = getattr(publisher, "register_workspace", None)
        if callable(register) and (action == "begin" or not callable(read_receipt)):
            if action == "begin" and registration_probe is not None:
                _ = register(workspace, deadline=deadline, registration_probe=registration_probe)
            else:
                _ = register(workspace, deadline=deadline)
        if callable(read_receipt):
            receipt = read_receipt(workspace)
            # Reject a stale receipt before waiting on the replacement's ACK.
            # The daemon issues a fresh begin if registration is needed.
            registration_required = receipt is None or (action != "begin" and registration != {"receipt": receipt})
            registration_result["workspace_registration"] = {"receipt": None if registration_required else receipt}

    if (
        publishing
        and not registration_required
        and getattr(publisher, "closed", False) is not True
        and time.monotonic() < deadline
    ):
        publisher.start()
        admissible = getattr(publisher, "workspace_admissible_without_overlay", None)
        if callable(admissible) and time.monotonic() < deadline:
            covered = bool(admissible(workspace, deadline=deadline))
        if time.monotonic() < deadline and getattr(publisher, "closed", False) is not True:
            if action in ("begin", "retry") and callable(nudge):
                _ = nudge()
            if type(wait_ms) is int and callable(wait):
                wait_deadline = min(deadline, time.monotonic() + wait_ms / 1_000)
                if not covered and _overlay_pending(worker, workspace):
                    _ = wait(wait_deadline, workspace=workspace)
                else:
                    _ = wait(wait_deadline)

    expired = time.monotonic() >= deadline
    if expired and not allow_late_ready:
        return {}
    response = _readiness_observation(
        worker, workspace, covered=covered, include_proof=include_proof, observed_only=expired or registration_required
    )
    response.update(registration_result)
    last_error = getattr(publisher, "last_error", None)
    if last_error is not None and (not isinstance(last_error, str) or len(last_error) > 128):
        last_error = "native_workspace_publication_error"
    response["workspace_convergence"] = {
        "closed": publishing and getattr(publisher, "closed", False) is True,
        "can_wait": publishing and callable(wait),
        "can_nudge": callable(nudge),
        "last_error": last_error,
        "resident_failure_streak": min(max(0, _resident_streak(publisher)), 1_000_000),
        "remaining_ms": max(0, int((deadline - time.monotonic()) * 1_000)),
    }
    return response


def observed_workspace_policy_binding(publisher: object, workspace: Path | None) -> dict[str, object] | None:
    """Re-read current ACK coverage without registering or waiting."""

    if workspace is None:
        current_binding = getattr(publisher, "current_snapshot_binding", None)
        binding = current_binding() if callable(current_binding) else None
    else:
        current_binding = getattr(publisher, "current_covered_workspace_binding", None)
        binding = current_binding(workspace) if callable(current_binding) else None
    return binding if isinstance(binding, dict) else None


def _readiness_observation(
    worker: HookWorker,
    workspace: Path | None,
    *,
    covered: bool,
    include_proof: bool,
    observed_only: bool = False,
) -> dict[str, object]:
    if observed_only and workspace is not None and worker._publish_native_policy:
        # During reply grace, a named workspace needs an ACK from the current
        # publisher. An unknown or unsettled workspace cannot start more work.
        binding = observed_workspace_policy_binding(worker.policy_snapshot_publisher, workspace)
        overlay_pending = binding is None
        covered = binding is not None
    else:
        overlay_pending = _overlay_pending(worker, workspace)
        binding = _publication_binding(worker, workspace, for_readiness=include_proof)
    response: dict[str, object] = {
        "workspace_preparation": {
            "acknowledged": binding is not None,
            "covered_by_ack": covered,
            "overlay_pending": overlay_pending,
        }
    }
    if include_proof and binding is not None and "direct_lane_proof" in binding:
        response["direct_lane_proof"] = binding["direct_lane_proof"]
    return response

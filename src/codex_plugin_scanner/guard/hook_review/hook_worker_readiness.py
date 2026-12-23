"""Bounded workspace admission after native publication acknowledgement."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from ..native_runtime import NativeRuntimeStatus, native_runtime_status
from .hook_workspace_convergence import converge_direct_workspace
from .hook_workspace_driver import run_workspace_driver, workspace_driver_path

if TYPE_CHECKING:
    from .hook_worker import HookWorker


def _resident_streak(publisher: Any) -> int:
    reader = getattr(publisher, "resident_failure_streak", None)
    streak = reader() if callable(reader) else 0
    return streak if isinstance(streak, int) else 0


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

    publisher = worker.policy_snapshot_publisher
    if not worker._publish_native_policy:
        return _publication_binding(worker, workspace, for_readiness=for_readiness)

    from . import hook_worker as owner

    def acknowledged_binding() -> dict[str, object] | None:
        # A timed hook must probe a pending workspace even if the watcher
        # previously found it overlay-free.
        return observed_workspace_policy_binding(
            publisher,
            workspace,
            include_proof=for_readiness,
            established_only=for_readiness,
            settled_only=not for_readiness,
        )

    binding = acknowledged_binding()
    if binding is not None:
        return binding
    readiness_deadline = now + owner._NATIVE_POLICY_READY_TIMEOUT_SECONDS
    if deadline is not None:
        readiness_deadline = min(readiness_deadline, deadline)
    if time.monotonic() >= readiness_deadline or getattr(publisher, "closed", False) is True:
        return None

    status_reader = getattr(publisher, "workspace_planner_runtime_status", None)
    runtime_status = cast(NativeRuntimeStatus | None, status_reader() if callable(status_reader) else None)
    confirmed_binding: dict[str, object] | None = None

    def confirm_binding() -> bool:
        nonlocal confirmed_binding
        confirmed_binding = observed_workspace_policy_binding(
            publisher,
            workspace,
            include_proof=for_readiness,
            probe_deadline=readiness_deadline,
        )
        return confirmed_binding is not None

    def recover_observed_binding() -> bool:
        nonlocal confirmed_binding
        if time.monotonic() >= readiness_deadline:
            return False
        confirmed_binding = acknowledged_binding()
        return confirmed_binding is not None

    outcome = converge_direct_workspace(
        readiness_deadline,
        lambda step: observe_direct_workspace(
            worker, workspace, step, deadline=readiness_deadline, for_readiness=for_readiness
        ),
        binding_ready=confirm_binding,
        binding_after_loss=recover_observed_binding,
        runtime_status=runtime_status,
        cold_start=(not for_readiness and runtime_status is None and callable(getattr(publisher, "nudge_retry", None))),
    )
    return confirmed_binding if outcome == "acknowledged" else None


def workspace_readiness_facts(
    worker: HookWorker,
    workspace: Path,
    *,
    deadline: float,
    include_proof: bool,
) -> dict[str, object]:
    """Return publisher observations for the native daemon's readiness decision."""

    publisher = worker.policy_snapshot_publisher
    if worker._publish_native_policy and isinstance(getattr(publisher, "guard_home", None), Path):
        binding = observed_workspace_policy_binding(
            publisher, workspace, include_proof=include_proof, established_only=True
        )
        if binding is not None:
            facts: dict[str, object] = {
                "workspace_preparation": {"acknowledged": True, "covered_by_ack": True, "overlay_pending": False}
            }
            if include_proof and "direct_lane_proof" in binding:
                facts["direct_lane_proof"] = binding["direct_lane_proof"]
            return facts
        if time.monotonic() >= deadline:
            return _readiness_observation(
                worker, workspace, covered=False, include_proof=include_proof, observed_only=True
            )
        status = native_runtime_status(deadline_monotonic=min(deadline, time.monotonic() + 0.05))
        executable = workspace_driver_path(status, deadline=deadline)
        if executable is not None:
            facts = {}

            def observe(step: dict[str, object]) -> dict[str, object]:
                observation = observe_direct_workspace(
                    worker, workspace, step, deadline=deadline, for_readiness=include_proof
                )
                facts.clear()
                facts.update(observation)
                return observation

            outcome = run_workspace_driver(executable, deadline, observe, None, None)
            if outcome == "ready":
                return {key: facts[key] for key in ("workspace_preparation", "direct_lane_proof") if key in facts}
            # A lost driver reply may follow registration or a wait. A
            # verified workspace binding can still answer without repeating either.
            return _readiness_observation(
                worker, workspace, covered=False, include_proof=include_proof, observed_only=True
            )

    return _readiness_observation(worker, workspace, covered=False, include_proof=include_proof, observed_only=True)


def observe_direct_workspace(
    worker: HookWorker,
    workspace: Path | None,
    step: dict[str, object],
    *,
    deadline: float,
    for_readiness: bool,
) -> dict[str, object]:
    step = dict(step)
    registration = step.pop("workspace_registration", None)
    if step == {"action": "begin"}:
        registration = {"receipt": None}
    return workspace_readiness_step(
        worker,
        workspace,
        step,
        deadline=deadline,
        include_proof=for_readiness,
        allow_late_ready=for_readiness,
        registration=registration,
    )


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

    from .hook_fail_closed import WORKSPACE_STEPS

    if not isinstance(step, dict) or (not allow_late_ready and time.monotonic() >= deadline):
        return {}
    action = step.get("action")
    calls = WORKSPACE_STEPS["actions"].get(action) if isinstance(action, str) else None
    if calls is None:
        return {}
    wait_ms = step.get("wait_ms")
    if "wait" in calls:
        if (
            set(step) != {"action", "wait_ms"}
            or type(wait_ms) is not int
            or not 0 < wait_ms <= WORKSPACE_STEPS["max_wait_ms"]
        ):
            return {}
    elif set(step) != {"action"}:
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
        if callable(register) and ("register" in calls or not callable(read_receipt)):
            if "register" in calls and registration_probe is not None:
                _ = register(workspace, deadline=deadline, registration_probe=registration_probe)
            else:
                _ = register(workspace, deadline=deadline)
        if callable(read_receipt):
            receipt = read_receipt(workspace)
            # Reject a stale receipt before waiting on the replacement's ACK.
            # The daemon issues a fresh begin if registration is needed.
            registration_required = receipt is None or ("check" in calls and registration != {"receipt": receipt})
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
            if "nudge" in calls and callable(nudge):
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


def observed_workspace_policy_binding(
    publisher: object,
    workspace: Path | None,
    *,
    include_proof: bool = False,
    probe_deadline: float | None = None,
    established_only: bool = False,
    settled_only: bool = False,
) -> dict[str, object] | None:
    """Re-read current ACK coverage without registering or waiting for publication."""

    if workspace is None:
        current_binding = getattr(publisher, "current_snapshot_binding", None)
        binding = current_binding() if callable(current_binding) else None
    else:
        current_binding = getattr(publisher, "current_covered_workspace_binding", None)
        kwargs: dict[str, object] = {}
        if include_proof:
            kwargs["include_proof"] = True
        if probe_deadline is not None:
            kwargs["probe_deadline"] = probe_deadline
        if established_only:
            kwargs["established_only"] = True
        if settled_only:
            kwargs["settled_only"] = True
        binding = current_binding(workspace, **kwargs) if callable(current_binding) else None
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
        binding = observed_workspace_policy_binding(
            worker.policy_snapshot_publisher, workspace, include_proof=include_proof
        )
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

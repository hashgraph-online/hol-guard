"""Bounded workspace admission after native publication acknowledgement."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from ..native_policy_publisher_transitions import (
    BINDING_COVERED_ONLY,
    BINDING_INITIAL,
    BINDING_OBSERVATION,
    BINDING_OPTIONS,
    BINDING_PENDING,
    BINDING_PREPARATION,
    BINDING_READERS,
)
from ..native_runtime import NativeRuntimeStatus, native_runtime_status
from ..native_stdio import driver_path, exchange
from .hook_fail_closed import WORKSPACE_STEPS

_DRIVER = WORKSPACE_STEPS["driver"]

if TYPE_CHECKING:
    from .hook_worker import HookWorker
    from .hook_worker_native import _HookWorkerNativeHost


def _drive(
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
    *,
    mode: Literal["binding", "observe"] = "binding",
    binding_ready: Callable[[], bool] | None = None,
    binding_after_loss: Callable[[], bool] | None = None,
    runtime_status: NativeRuntimeStatus | None = None,
    cold_start: bool = False,
) -> str:
    """Exchange publisher observations once under the caller's deadline."""
    plan = _DRIVER[mode]
    initial = None
    if plan["initial"][int(cold_start)]:
        initial = observe(dict(_DRIVER["begin"]))
        if binding_after_loss is not None and binding_after_loss():
            return cast(str, _DRIVER["recovered"][1])
    status = runtime_status or native_runtime_status(
        deadline_monotonic=min(deadline, time.monotonic() + plan["probe_ms"] / 1000),
        backoff_on_probe_failure=plan["backoff"],
    )
    executable = driver_path(_DRIVER, deadline, status)
    outcome = (
        "unavailable"
        if executable is None
        else _exchange_observations(executable, deadline, observe, binding_ready, initial)
    )
    result = plan["result"][outcome]
    if result == "recover":
        result = _DRIVER["recovered"][int(binding_after_loss is not None and binding_after_loss())]
    return cast(str, result)


def _exchange_observations(
    executable: Path,
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
    binding_ready: Callable[[], bool] | None,
    initial: dict[str, object] | None,
) -> str:
    def respond(message: dict[str, object]) -> dict[str, object] | None:
        nonlocal initial
        if initial is not None and message != _DRIVER["begin"]:
            return None
        if message == _DRIVER["confirm"]:
            return None if binding_ready is None else {_DRIVER["ack"]: binding_ready()}
        observation = observe(message) if initial is None else initial
        initial = None
        return {key: observation.get(key) for key in _DRIVER["fields"]}

    def start() -> dict[str, object]:
        remaining, required = _DRIVER["start"]
        return {remaining: max(0, int((deadline - time.monotonic()) * 1000)), required: binding_ready is not None}

    outcome = exchange(executable, deadline, _DRIVER, start, respond)
    return outcome if isinstance(outcome, str) else "unavailable"


def publication_failure(publisher: Any, phase: str) -> dict[str, object]:
    limits = WORKSPACE_STEPS["failure"]
    error = getattr(publisher, "last_error", None)
    if error is not None and (not isinstance(error, str) or len(error) > limits["max_error_chars"]):
        error = limits["invalid"][phase]
    reader = getattr(publisher, "resident_failure_streak", None)
    streak = reader() if callable(reader) else 0
    return {
        "last_error": error,
        "resident_failure_streak": min(max(0, streak), limits["max_streak"]) if type(streak) is int else 0,
    }


def _overlay_pending(worker: HookWorker, workspace: Path | None) -> bool:
    if not worker._publish_native_policy:
        return False
    pending = getattr(worker.policy_snapshot_publisher, "workspace_policy_pending", None)
    return bool(callable(pending) and pending(workspace))


def read_workspace_binding(
    worker: HookWorker | _HookWorkerNativeHost,
    workspace: Path | None,
    mode: str,
    *,
    proof: bool = False,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Run the pinned publisher reads against the live handles. Never cache an ACK."""
    from . import hook_worker as owner

    publisher = worker.policy_snapshot_publisher
    if workspace is None and mode in BINDING_OPTIONS:
        mode = "global"
    for name in BINDING_READERS[mode]:
        if name == "acked_snapshot_binding_for_store":
            return owner.acked_snapshot_binding_for_store(worker.store)
        read = getattr(publisher, name, None)
        if not callable(read):
            continue
        if name == "current_covered_workspace_binding":
            options = dict(BINDING_OPTIONS[mode])
            if proof:
                options["include_proof"] = True
            if deadline is not None:
                options["probe_deadline"] = deadline
            binding = read(workspace, **options)
        elif name == "current_workspace_readiness_binding":
            binding = read(workspace)
        else:
            binding = read()
        if isinstance(binding, dict):
            return binding
    return None


def prepare_workspace_policy(
    worker: HookWorker,
    workspace: Path | None = None,
    *,
    deadline: float | None = None,
    now: float,
    for_readiness: bool = False,
) -> dict[str, object] | None:
    """Prepare an ACKed workspace policy for direct Python callers."""

    from . import hook_worker as owner

    publisher = worker.policy_snapshot_publisher
    initial = BINDING_INITIAL[worker._publish_native_policy, for_readiness]

    def acknowledged_binding() -> dict[str, object] | None:
        return read_workspace_binding(worker, workspace, initial, proof=for_readiness)

    binding = acknowledged_binding()
    if binding is not None or not worker._publish_native_policy:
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
        confirmed_binding = read_workspace_binding(
            worker, workspace, "confirm", proof=for_readiness, deadline=readiness_deadline
        )
        return confirmed_binding is not None

    def recover_observed_binding() -> bool:
        nonlocal confirmed_binding
        if time.monotonic() >= readiness_deadline:
            return False
        confirmed_binding = acknowledged_binding()
        return confirmed_binding is not None

    outcome = _drive(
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
        binding = read_workspace_binding(worker, workspace, "established", proof=include_proof)
        if binding is not None:
            return _preparation("established", binding, include_proof, False, False)
        if time.monotonic() >= deadline:
            return _readiness_observation(
                worker, workspace, covered=False, include_proof=include_proof, observed_only=True
            )
        facts = {}

        def observe(step: dict[str, object]) -> dict[str, object]:
            observation = observe_direct_workspace(
                worker, workspace, step, deadline=deadline, for_readiness=include_proof
            )
            facts.clear()
            facts.update(observation)
            return observation

        if _drive(deadline, observe, mode="observe") == "ready":
            return {key: facts[key] for key in WORKSPACE_STEPS["driver"]["facts"] if key in facts}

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

    if not isinstance(step, dict) or (not allow_late_ready and time.monotonic() >= deadline):
        return {}
    action = step.get("action")
    plan = WORKSPACE_STEPS["actions"].get(action) if isinstance(action, str) else None
    if plan is None or step.keys() != set(plan["fields"]):
        return {}
    wait_ms = step.get("wait_ms")
    if "wait_ms" in step and (type(wait_ms) is not int or not 0 < wait_ms <= WORKSPACE_STEPS["max_wait_ms"]):
        return {}

    publisher = worker.policy_snapshot_publisher
    wait = getattr(publisher, "wait_until_ready", None)
    nudge = getattr(publisher, "nudge_retry", None)
    covered = False
    registration_result: dict[str, object] = {}
    registration_required = False
    publishing = worker._publish_native_policy
    read_receipt = getattr(publisher, "workspace_registration_receipt", None)
    registered = registration is not None and workspace is not None and callable(read_receipt)
    for call in plan["registered" if registered else "legacy"]:
        if not publishing or getattr(publisher, "closed", False) is True or time.monotonic() >= deadline:
            break
        if call in ("register", "register_with_probe"):
            register = getattr(publisher, "register_workspace", None)
            if callable(register):
                if call == "register_with_probe" and registration_probe is not None:
                    _ = register(workspace, deadline=deadline, registration_probe=registration_probe)
                else:
                    _ = register(workspace, deadline=deadline)
        elif call in ("capture", "verify") and callable(read_receipt):
            receipt = read_receipt(workspace)
            if receipt is None or (call == "verify" and registration != {"receipt": receipt}):
                registration_result["workspace_registration"] = {"receipt": None}
                registration_required = True
                break
            registration_result["workspace_registration"] = {"receipt": receipt}
        elif call == "start":
            publisher.start()
        elif call == "coverage":
            admissible = getattr(publisher, "workspace_admissible_without_overlay", None)
            if callable(admissible):
                covered = bool(admissible(workspace, deadline=deadline))
        elif call == "nudge" and callable(nudge):
            _ = nudge()
        elif call == "wait_uncovered_overlay" and type(wait_ms) is int and callable(wait):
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
    response["workspace_convergence"] = {
        "closed": publishing and getattr(publisher, "closed", False) is True,
        "can_wait": publishing and callable(wait),
        "can_nudge": callable(nudge),
        **publication_failure(publisher, "observation"),
        "remaining_ms": max(0, int((deadline - time.monotonic()) * 1_000)),
    }
    return response


def _preparation(
    mode: str,
    binding: dict[str, object] | None,
    include_proof: bool,
    covered: bool,
    pending: bool,
) -> dict[str, object]:
    fields = BINDING_PREPARATION[mode in BINDING_COVERED_ONLY, binding is not None, covered, pending]
    response: dict[str, object] = {"workspace_preparation": dict(fields)}
    if include_proof and binding is not None and "direct_lane_proof" in binding:
        response["direct_lane_proof"] = binding["direct_lane_proof"]
    return response


def _readiness_observation(
    worker: HookWorker,
    workspace: Path | None,
    *,
    covered: bool,
    include_proof: bool,
    observed_only: bool = False,
) -> dict[str, object]:
    mode = BINDING_OBSERVATION[
        worker._publish_native_policy,
        workspace is not None,
        observed_only,
        include_proof,
        callable(getattr(worker.policy_snapshot_publisher, "current_workspace_readiness_binding", None)),
    ]
    pending = mode in BINDING_PENDING and _overlay_pending(worker, workspace)
    binding = read_workspace_binding(worker, workspace, mode, proof=include_proof)
    return _preparation(mode, binding, include_proof, covered, pending)

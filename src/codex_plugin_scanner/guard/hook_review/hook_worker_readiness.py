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
_PUBLISHER = {**_DRIVER, "feature": "native-hook-workspace-publisher-v1"}
_WAIT = {key: _PUBLISHER[key] for key in ("command", "max_frame", "reply_limit")}
_WAIT.update(request="publisher", result="result")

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
    executable = driver_path(_PUBLISHER if isinstance(observe, _Publisher) else _DRIVER, deadline, status)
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
        if isinstance(observe, _Publisher) and isinstance(request := message.get("publisher"), dict):
            return observe.perform(request)
        observation = observe(message) if initial is None else initial
        initial = None
        return {key: observation.get(key) for key in _DRIVER["fields"]}

    def start() -> dict[str, object]:
        remaining, required = _DRIVER["start"]
        return {
            remaining: max(0, int((deadline - time.monotonic()) * 1000)),
            required: binding_ready is not None,
            **({"publisher_calls": True} if isinstance(observe, _Publisher) else {}),
        }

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
        query_binding = getattr(publisher, name, None)
        if not callable(query_binding):
            continue
        if name == "current_covered_workspace_binding":
            options = dict(BINDING_OPTIONS[mode])
            if proof:
                options["include_proof"] = True
            if deadline is not None:
                options["probe_deadline"] = deadline
            binding = query_binding(workspace, **options)
        elif name == "current_workspace_readiness_binding":
            binding = query_binding(workspace)
        else:
            binding = query_binding()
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
        _Publisher(worker, workspace, readiness_deadline, for_readiness),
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
        observe = _Publisher(worker, workspace, deadline, include_proof)
        if _drive(deadline, observe, mode="observe") == "ready":
            facts = observe.facts
            return {key: facts[key] for key in WORKSPACE_STEPS["driver"]["facts"] if key in facts}

    return _readiness_observation(worker, workspace, covered=False, include_proof=include_proof, observed_only=True)


class _Publisher:
    """Keep live handles and proofs local while Rust drives the publisher."""

    def __init__(self, worker: HookWorker, workspace: Path | None, deadline: float, proof: bool):
        self.worker, self.workspace, self.deadline, self.proof = worker, workspace, deadline, proof
        self.facts: dict[str, object] = {}

    def __call__(self, step: dict[str, object]) -> dict[str, object]:
        settled = step.get("settled")
        if isinstance(settled, dict):
            self.facts = self.observe(settled, self.proof)
        else:
            self.facts = observe_direct_workspace(
                self.worker, self.workspace, step, deadline=self.deadline, for_readiness=self.proof
            )
        return self.facts

    def perform(self, request: dict[str, Any]) -> dict[str, object]:
        owner = self.worker.policy_snapshot_publisher
        op = request["op"]
        if op == "access":
            return {
                "receipts": self.workspace is not None
                and callable(getattr(owner, "workspace_registration_receipt", None))
            }
        if (
            not self.worker._publish_native_policy
            or getattr(owner, "closed", False) is True
            or time.monotonic() >= self.deadline
        ):
            return {"stopped": True}
        if op in ("verify", "capture"):
            return {"value": owner.workspace_registration_receipt(self.workspace)}
        if op in ("register", "register_with_probe"):
            register = getattr(owner, "register_workspace", None)
            if callable(register):
                probe = request.get("probe")
                register(
                    self.workspace,
                    deadline=self.deadline,
                    **({"registration_probe": probe} if probe is not None else {}),
                )
        elif op == "start":
            owner.start()
        elif op == "coverage":
            admissible = getattr(owner, "workspace_admissible_without_overlay", None)
            return {"value": bool(callable(admissible) and admissible(self.workspace, deadline=self.deadline))}
        elif op == "nudge":
            nudge = getattr(owner, "nudge_retry", None)
            if callable(nudge):
                nudge()
        elif op == "pending":
            return {"value": _overlay_pending(self.worker, self.workspace)}
        elif op == "wait":
            wait = getattr(owner, "wait_until_ready", None)
            if callable(wait):
                until = min(self.deadline, time.monotonic() + request["wait_ms"] / 1000)
                wait(until, **({"workspace": self.workspace} if request["workspace"] else {}))
        else:
            raise ValueError("invalid workspace publisher operation")
        return {}

    def observe(self, result: dict[str, Any], late: bool) -> dict[str, object]:
        expired = time.monotonic() >= self.deadline
        if expired and not late:
            return {}
        registration = result.get("workspace_registration")
        owner = self.worker.policy_snapshot_publisher
        publishing = self.worker._publish_native_policy
        response = _readiness_observation(
            self.worker,
            self.workspace,
            covered=result["covered"],
            include_proof=self.proof,
            observed_only=expired or registration == {"receipt": None},
        )
        if registration is not None:
            response["workspace_registration"] = registration
        response["workspace_convergence"] = {
            "closed": publishing and getattr(owner, "closed", False) is True,
            "can_wait": publishing and callable(getattr(owner, "wait_until_ready", None)),
            "can_nudge": callable(getattr(owner, "nudge_retry", None)),
            **publication_failure(owner, "observation"),
            "remaining_ms": max(0, int((self.deadline - time.monotonic()) * 1_000)),
        }
        return response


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

    channel = _Publisher(worker, workspace, deadline, include_proof)
    if action != "begin":
        if time.monotonic() >= deadline:
            return channel.observe({"covered": False}, allow_late_ready)
        path = driver_path(_PUBLISHER, deadline, native_runtime_status(deadline_monotonic=deadline))
        result = (
            None
            if path is None
            else exchange(
                path,
                deadline,
                _WAIT,
                {"publisher_wait": step, "registration": registration},
                channel.perform,
                propagate_callback_errors=True,
            )
        )
        if not isinstance(result, dict):
            # A late ACK may be read, but never replay a wait or nudge.
            if allow_late_ready and time.monotonic() >= deadline:
                return channel.observe({"covered": False}, True)
            return {}
        return channel.observe(result, allow_late_ready)

    # Start cold publication before runtime discovery. This single pass
    # never verifies an earlier receipt, schedules a wait or retries.
    registered = registration is not None and channel.perform({"op": "access"})["receipts"]
    initial: dict[str, Any] = {"covered": False}
    for call in plan["registered" if registered else "legacy"]:
        reply = channel.perform({"op": call, "probe": registration_probe})
        if reply.get("stopped"):
            break
        if call == "capture":
            initial["workspace_registration"] = {"receipt": reply["value"]}
            if reply["value"] is None:
                break
        if call == "coverage":
            initial["covered"] = reply["value"]
    return channel.observe(initial, allow_late_ready)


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

"""Carry direct publisher observations to the native workspace planner."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from contextvars import copy_context
from pathlib import Path
from typing import Literal
from uuid import uuid4

from ..mdm.runtime_request import runtime_answer
from ..native_execution import _resident_request
from ..native_runtime import native_runtime_status
from ..native_runtime_values import NativeRuntimeStatus
from .hook_workspace_driver import FEATURE as DRIVER_FEATURE
from .hook_workspace_driver import run_workspace_driver

_FEATURE = "hook-workspace-direct-convergence-v1"
_RESULT_SCHEMA = "guard-hook-policy-admission-result.v1"
_PROBE_BUDGET = 0.15
_RESIDENT_PROBE_BUDGET = 0.05
_PLANNER_RETRY_PAUSE = 0.05
_COLD_PLAN_SLOT = threading.Lock()


def converge_direct_workspace(
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
    *,
    binding_ready: Callable[[], bool] | None = None,
    resident: tuple[Path, NativeRuntimeStatus] | None = None,
    cold_home: Path | None = None,
) -> Literal["unsupported", "unavailable", "refused", "ready", "acknowledged"]:
    """Carry the planner's outcome back to the publisher."""

    step: dict[str, object] = {"action": "begin"}
    # Start publication before probing the executable so a cold timed hook
    # spends that probe budget in parallel with the first publication.
    initial = observe(step) if cold_home is not None else None
    if initial is not None and binding_ready is not None and binding_ready():
        return "acknowledged"
    status = (
        resident[1]
        if resident is not None
        else native_runtime_status(
            deadline_monotonic=min(deadline, time.monotonic() + _PROBE_BUDGET), backoff_on_probe_failure=False
        )
    )
    if status.capabilities is None or _FEATURE not in status.capabilities.features:
        return "unsupported"
    if DRIVER_FEATURE in status.capabilities.features and status.available and status.compatible and status.identity:
        outcome = run_workspace_driver(status.identity.path, deadline, observe, binding_ready, initial)
        if outcome != "unavailable":
            return outcome
        # The driver may already have registered the workspace or waited on
        # the publisher. Only reuse an observed ACK after losing its reply.
        return "acknowledged" if binding_ready is not None and binding_ready() else "refused"
    if cold_home is not None:
        resident = cold_home, status
    while True:
        observation = observe(step) if initial is None else initial
        initial = None
        # A current ACK needs no decision about how long to wait for one.
        # This also covers a publication completed during the condition wait.
        if binding_ready is not None and binding_ready():
            return "acknowledged"
        after_begin = step["action"] == "begin"
        response, request_id = _plan_step(
            observation,
            deadline,
            after_begin=after_begin,
            binding_ready=binding_ready,
            resident=resident,
            cold_start=cold_home is not None,
        )
        if isinstance(response, str):
            return response
        if response is None:
            return "unavailable"
        result = response.get("result") if response.get("schema") == _RESULT_SCHEMA else None
        plan = (
            result.get("workspace_step")
            if isinstance(result, dict) and result.get("request_id") == request_id
            else None
        )
        if not isinstance(plan, dict):
            return "refused"
        action = plan.get("action")
        if plan == {"action": "ready"}:
            return "ready"
        wait_ms = plan.get("wait_ms")
        if (
            action != ("wait" if after_begin else "retry")
            or set(plan) != {"action", "wait_ms"}
            or type(wait_ms) is not int
            or not 0 < wait_ms <= 25_000
        ):
            return "refused"
        # An authenticated wait can describe an ACK that arrived during the
        # resident round trip. Reuse the current covered binding in that case.
        if resident is not None and binding_ready is not None and binding_ready():
            return "acknowledged"
        if time.monotonic() >= deadline:
            return "refused"
        step = plan


def _plan_step(
    observation: dict[str, object],
    deadline: float,
    *,
    after_begin: bool,
    binding_ready: Callable[[], bool] | None,
    resident: tuple[Path, NativeRuntimeStatus] | None,
    cold_start: bool,
) -> tuple[dict[str, object] | Literal["acknowledged"] | None, str]:
    request_id = uuid4().hex
    while True:
        started = time.monotonic()
        if started >= deadline:
            # The caller can still read an acknowledged binding without another process.
            return None, request_id
        step_facts: dict[str, object] = {
            "workspace_preparation": observation.get("workspace_preparation"),
            "workspace_convergence": observation.get("workspace_convergence"),
            "remaining_ms": max(0, int((deadline - started) * 1_000)),
            "after_begin": after_begin,
        }
        request: dict[str, object] = {
            "schema": "guard-hook-policy-admission-request.v1",
            "request_id": request_id,
            "direct_workspace_step": step_facts,
        }
        if resident is not None:
            guard_home, status = resident
            probe_timeout = min(deadline - started, _RESIDENT_PROBE_BUDGET)
            response = _resident_request(
                operation="hook_policy_admission",
                request=request,
                guard_home=guard_home,
                timeout_seconds=probe_timeout,
                required_feature=_FEATURE,
                response_schema=_RESULT_SCHEMA,
                record_resilience=False,
                idle_only=True,
                deadline_monotonic=started + probe_timeout,
                status=status,
            )
            if response is not None or not (cold_start and after_begin):
                return response, request_id
            # Registration can leave an idle stream even before the first
            # publication. A cold caller can bootstrap with one standalone
            # plan. Subsequent steps use the idle stream when it is available.
            started = time.monotonic()
            if started >= deadline:
                return None, request_id
            step_facts["remaining_ms"] = max(0, int((deadline - started) * 1_000))
        # Publication may be waiting for a busy resident. This pure planning
        # command runs independently of the resident stream and its backoff.
        probe_deadline = min(deadline, started + _PROBE_BUDGET)
        if cold_start:
            response = _cold_workspace_plan(request, probe_deadline)
        else:
            response = runtime_answer(
                _FEATURE, "hook-policy-admission", request, output_limit=64 * 1024, deadline=probe_deadline
            )
        if response is not None:
            return response, request_id
        # Publication can finish while an unanswered plan uses its budget.
        # Preserve the remaining time for review once the current ACK covers it.
        if binding_ready is not None and binding_ready():
            return "acknowledged", request_id
        if cold_start:
            return None, request_id
        # The pure planner can be retried without replaying the registration
        # or condition wait that produced this observation.
        remaining = deadline - time.monotonic()
        if remaining <= _PLANNER_RETRY_PAUSE:
            return None, request_id
        time.sleep(_PLANNER_RETRY_PAUSE)


def _cold_workspace_plan(request: dict[str, object], deadline: float) -> dict[str, object] | None:
    if time.monotonic() >= deadline or not _COLD_PLAN_SLOT.acquire(blocking=False):
        return None
    answer: list[dict[str, object] | None] = []
    context = copy_context()

    def plan() -> None:
        try:
            answer.append(
                context.run(
                    runtime_answer,
                    _FEATURE,
                    "hook-policy-admission",
                    request,
                    output_limit=64 * 1024,
                    deadline=deadline,
                    bounded_input=True,
                )
            )
        except (OSError, RuntimeError, ValueError):
            pass
        finally:
            _COLD_PLAN_SLOT.release()

    # Keep launcher containment cleanup outside the hook's wait budget. Only
    # one cold standalone plan may occupy the launcher at a time.
    probe = threading.Thread(target=plan, name="hol-guard-cold-workspace-plan", daemon=True)
    try:
        probe.start()
    except RuntimeError:
        _COLD_PLAN_SLOT.release()
        return None
    probe.join(max(0.0, deadline - time.monotonic()))
    if time.monotonic() < deadline and not probe.is_alive() and answer:
        return answer[0]
    return None

"""Carry direct publisher observations to the native workspace planner."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

from ..mdm.runtime_request import runtime_answer
from ..native_execution import _resident_request
from ..native_runtime import native_runtime_status

_FEATURE = "hook-workspace-direct-convergence-v1"
_RESULT_SCHEMA = "guard-hook-policy-admission-result.v1"
_PROBE_BUDGET = 0.15


def converge_direct_workspace(
    guard_home: Path,
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
) -> bool | None:
    """Return None for an older runtime and False for an unconfirmed ACK."""

    status = native_runtime_status(deadline_monotonic=min(deadline, time.monotonic() + _PROBE_BUDGET))
    if status.capabilities is None or _FEATURE not in status.capabilities.features:
        return None
    step: dict[str, object] = {"action": "begin"}
    while True:
        observation = observe(step)
        after_begin = step["action"] == "begin"
        started = time.monotonic()
        # The final observation can report an already acknowledged workspace
        # at the wait boundary. The extra operation cannot authorize a wait.
        probe_deadline = started + _PROBE_BUDGET
        if started < deadline:
            probe_deadline = min(deadline, probe_deadline)
        request_id = uuid4().hex
        request = {
            "schema": "guard-hook-policy-admission-request.v1",
            "request_id": request_id,
            "direct_workspace_step": {
                "workspace_preparation": observation.get("workspace_preparation"),
                "workspace_convergence": observation.get("workspace_convergence"),
                "remaining_ms": max(0, int((deadline - started) * 1_000)),
                "after_begin": after_begin,
            },
        }
        timeout = min(0.05, probe_deadline - time.monotonic())
        response = (
            _resident_request(
                operation="hook_policy_admission",
                request=request,
                guard_home=guard_home,
                timeout_seconds=timeout,
                required_feature=_FEATURE,
                response_schema=_RESULT_SCHEMA,
                status=status,
                record_resilience=False,
                diagnostic=True,
            )
            if timeout > 0
            else None
        )
        if response is None:
            response = runtime_answer(
                _FEATURE, "hook-policy-admission", request, output_limit=64 * 1024, deadline=probe_deadline
            )
        result = response.get("result") if response is not None and response.get("schema") == _RESULT_SCHEMA else None
        plan = (
            result.get("workspace_step")
            if isinstance(result, dict) and result.get("request_id") == request_id
            else None
        )
        if not isinstance(plan, dict):
            return False
        action = plan.get("action")
        if plan == {"action": "ready"}:
            return True
        wait_ms = plan.get("wait_ms")
        if (
            action != ("wait" if after_begin else "retry")
            or set(plan) != {"action", "wait_ms"}
            or type(wait_ms) is not int
            or not 0 < wait_ms <= 25_000
            or time.monotonic() >= deadline
        ):
            return False
        step = plan

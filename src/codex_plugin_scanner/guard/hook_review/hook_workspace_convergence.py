"""Carry direct publisher observations to the native workspace driver."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Literal

from ..native_runtime import native_runtime_status
from ..native_runtime_values import NativeRuntimeStatus
from .hook_workspace_driver import run_workspace_driver, workspace_driver_path

_PROBE_BUDGET = 0.15


def converge_direct_workspace(
    deadline: float,
    observe: Callable[[dict[str, object]], dict[str, object]],
    *,
    binding_ready: Callable[[], bool] | None = None,
    binding_after_loss: Callable[[], bool] | None = None,
    runtime_status: NativeRuntimeStatus | None = None,
    cold_start: bool = False,
) -> Literal["refused", "acknowledged"]:
    """Carry the driver's outcome back to the publisher."""

    # On a cold hook, publication can progress while the runtime is probed.
    initial = observe({"action": "begin"}) if cold_start else None
    if initial is not None and binding_after_loss is not None and binding_after_loss():
        return "acknowledged"
    status = runtime_status or native_runtime_status(
        deadline_monotonic=min(deadline, time.monotonic() + _PROBE_BUDGET), backoff_on_probe_failure=False
    )
    executable = workspace_driver_path(status, deadline=deadline)
    if executable is None:
        return "acknowledged" if binding_after_loss is not None and binding_after_loss() else "refused"
    outcome = run_workspace_driver(executable, deadline, observe, binding_ready, initial)
    if outcome in ("acknowledged", "refused"):
        return outcome
    # The driver may already have registered the workspace or waited on
    # the publisher. Only reuse an observed ACK after losing its reply.
    return "acknowledged" if binding_after_loss is not None and binding_after_loss() else "refused"

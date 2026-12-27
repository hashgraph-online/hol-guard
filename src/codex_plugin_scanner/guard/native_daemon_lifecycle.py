"""Wait for a transient installed native capability probe miss."""

from __future__ import annotations

import time

from .native_runtime import native_runtime_probe_missed, native_runtime_status

_RUNTIME_PROBE_WAIT_SECONDS = 15.0
_RUNTIME_PROBE_RETRY_SECONDS = 0.3


class NativeDaemonLifecycleError(RuntimeError):
    """No authoritative native answer; callers must fail closed.

    This is not a ``ValueError``. Health probes catch ``ValueError`` to mean
    the payload is stale or unreadable, and a resident outage must not take
    that path.
    """


def await_native_runtime(timeout_seconds: float) -> float:
    """Wait out a transient capability-probe miss before asking the resident.

    A freshly installed runtime can fail its first ``capabilities`` probe on a cold host; that miss is
    never cached and clears on the next attempt. Without a wait the one lifecycle request reads the miss
    as "no resident" and the daemon operation fails. The verdict stays the resident's: this only waits
    for the runtime to become usable and never decides anything. Only an installed runtime whose probe
    missed is waited on; no runtime at all, or a real incompatibility, returns at once. Returns the
    seconds spent so the caller can charge them against the request budget.
    """

    started = time.monotonic()
    deadline = started + min(timeout_seconds, _RUNTIME_PROBE_WAIT_SECONDS)
    waited = False
    while True:
        status = native_runtime_status(deadline_monotonic=deadline)
        if status.available and status.capabilities is not None:
            break
        if status.identity is not None or not native_runtime_probe_missed():
            break  # A manifest error or no runtime at all is not transient; report it as is.
        if time.monotonic() + _RUNTIME_PROBE_RETRY_SECONDS >= deadline:
            break
        waited = True
        time.sleep(_RUNTIME_PROBE_RETRY_SECONDS)
    # A runtime that was usable at once costs the request nothing; only a real wait is charged to it.
    return time.monotonic() - started if waited else 0.0

"""Daemon route, origin and session policy answered by the native runtime.

The daemon's HTTP framing, token verification and response rendering stay in
Python. Which routes need a header token, which a dashboard session may reach,
whether an ``Origin`` may call a path, whether verified session claims
authorize a request, and how an approval-resolution body is validated are
decided by the resident (``daemon_route``). There is no Python evaluator: a
reply that is not a bound, strictly decoded ``ok`` raises
``NativeDaemonRouteError`` and callers fail closed.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .native_execution import _resident_request
from .native_resident_decision import ResidentOperation, resident_decide, shape_fields
from .native_runtime import NativeRuntimeStatus, _scoped_manifest_still_valid
from .native_runtime_request_scope import _status_binary_unchanged

DAEMON_ROUTE_FEATURE = "daemon-route-v1"
_TIMEOUT_SECONDS = 2.0


class NativeDaemonRouteError(RuntimeError):
    """No authoritative answer; ``code`` says why, for diagnostics only."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


_OPERATION = ResidentOperation(
    operation="daemon_route",
    feature=DAEMON_ROUTE_FEATURE,
    prefix="native_daemon_route",
    request_schema="guard-daemon-route-request.v1",
    request_id_prefix="daemon-route",
    result_schema="guard-daemon-route-result.v1",
    timeout_seconds=_TIMEOUT_SECONDS,
    error=NativeDaemonRouteError,
)


# Every daemon request asks the resident, so a burst would otherwise lease one
# resident process per concurrent request. The answer takes about a
# millisecond, so a handful of in-flight round trips is enough. Only the
# round trip holds a slot: request preparation and validation stay outside it,
# so a slot is never held while its owner waits for the interpreter lock.
# Waiting for a slot and the round trip share one monotonic deadline of the
# operation timeout: a caller never waits longer than that in total, and an
# ask with no time left fails closed without reaching the resident.
_MAX_CONCURRENT_ASKS = 8
_ASK_SLOTS = threading.BoundedSemaphore(_MAX_CONCURRENT_ASKS)


def _decide(
    query: Mapping[str, object],
    guard_home: Path | None,
    fields: Mapping[str, Any],
    validate: Callable[[dict[str, Any]], None] | None = None,
    *,
    operation: ResidentOperation | None = None,
    max_request_bytes: int | None = None,
    slots: threading.BoundedSemaphore | None = None,
    request_budget_after_preflight: bool = False,
    selected_status: NativeRuntimeStatus | None = None,
) -> dict[str, Any]:
    """Ask the resident and return its payload once it is bound and strictly shaped.

    ``operation`` selects the resident operation; every daemon operation shares
    the in-flight ask slots and the pinned transport. ``max_request_bytes``
    raises the envelope cap for an operation that carries larger requests.
    ``slots`` replaces the shared in-flight ask slots for an operation that
    must not contend with the short route asks.
    ``request_budget_after_preflight`` lets optional control calls finish the
    separately bounded native bootstrap before starting their RPC budget.
    Hook and other callers retain their original total preparation budget.
    """

    operation = operation or _OPERATION
    size_cap = {} if max_request_bytes is None else {"max_request_bytes": max_request_bytes}

    def check(payload: dict[str, Any]) -> None:
        shape_fields(payload, {"kind": str, **fields}, lambda: operation.fail(operation.invalid))
        if validate is not None:
            validate(payload)

    ask_slots = slots or _ASK_SLOTS
    deadline = None if request_budget_after_preflight else time.monotonic() + operation.timeout_seconds

    def bounded_request(*, timeout_seconds: float, **kwargs: Any) -> dict[str, object] | None:
        nonlocal deadline
        if deadline is None:
            deadline = time.monotonic() + operation.timeout_seconds
        if not ask_slots.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return None
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if selected_status is not None:
                if not _status_binary_unchanged(selected_status) or not _scoped_manifest_still_valid(selected_status):
                    # The selected binary or bundled manifest changed while
                    # the request was being prepared. Refuse, never reselect.
                    return None
                # Freshness checks share the existing request deadline.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
            return _resident_request(timeout_seconds=min(timeout_seconds, remaining), **size_cap, **kwargs)
        finally:
            ask_slots.release()

    if selected_status is None:
        return resident_decide(operation, bounded_request, query, guard_home, check)
    return resident_decide(operation, bounded_request, query, guard_home, check, selected_status=selected_status)


__all__ = [
    "DAEMON_ROUTE_FEATURE",
    "NativeDaemonRouteError",
]

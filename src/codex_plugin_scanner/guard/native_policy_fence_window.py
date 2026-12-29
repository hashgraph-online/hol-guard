"""Transport for the resident's policy-source fence wait and accounting."""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import copy_context
from pathlib import Path
from threading import Event, Lock, Thread
from typing import cast, final

from .mdm.runtime_request import runtime_answer
from .native_execution import _resident_request
from .native_guard_store import NativeGuardStoreUnavailable
from .native_hook_availability import offline_availability, projected_route
from .native_hook_review_binding import native_hook_review_binding
from .native_process_stop_scope import native_stdio_lease

_TRANSPORT = offline_availability()["review_refresh"]["transport"]
_PLANNER = _TRANSPORT["planner"]
_TIMEOUT_SECONDS = _TRANSPORT["timeout_ms"] / 1000
_REFRESH_PLAN_SLOT = Lock()

POLICY_SOURCE_FENCE_ERROR = _TRANSPORT["busy"]
POLICY_UPDATE_PENDING_REASON_CODE = _TRANSPORT["pending"]
POLICY_UPDATE_PENDING_REASON = _TRANSPORT["reason"]


class PolicySourceFenceBusyError(RuntimeError):
    """Native admission was refused because the fence is held."""


def _fence_request(
    guard_home: Path,
    *,
    action: str,
    request_id: str,
    deadline: float | None,
    **fields: object,
) -> dict[str, object] | None:
    canonical_home = guard_home
    request: dict[str, object] = {
        "schema": _TRANSPORT["request"],
        "request_id": request_id,
        "guard_home": str(canonical_home),
        "action": action,
        "persist_events": True,
        **fields,
    }
    try:
        # Leave is cleanup for a successful enter. Keep its short transport
        # budget even when the hook's decision deadline has elapsed so the
        # resident registration cannot be stranded.
        timeout_seconds = _TIMEOUT_SECONDS
        if action not in _TRANSPORT["cleanup"] and deadline is not None:
            timeout_seconds = min(timeout_seconds, deadline - time.monotonic())
        if timeout_seconds <= 0:
            return None
        reply = _resident_request(
            operation="hook_policy_fence_window",
            request=request,
            guard_home=canonical_home,
            timeout_seconds=timeout_seconds,
            required_feature=_TRANSPORT["features"][action],
            response_schema=_TRANSPORT["result"],
            record_resilience=False,
            diagnostic=action in _TRANSPORT["diagnostic"],
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        reply = None
    result = _bound_fence_result(reply, request_id)
    decision = result.get("decision") if result is not None else None
    kind = decision.get("decision") if isinstance(decision, dict) else None
    required = _PLANNER["required"].get(kind) if isinstance(kind, str) else None
    if result is not None and (required is None or (isinstance(decision, dict) and required in decision)):
        return result
    if (
        deadline is not None
        and action in _PLANNER["actions"]
        and fields.get("failure_code") != POLICY_SOURCE_FENCE_ERROR
    ):
        # Limit this read-only planner to one short call. The hook still
        # needs time to acquire a binding and render under its own deadline.
        # An earlier resident may omit the mode. Only a Rust plan can supply it.
        # Fence waits still use the resident, which registers the resulting attempt.
        fallback = _standalone_refresh(request, deadline)
        if fallback is not None and fallback.get("schema") == _TRANSPORT["result"]:
            return _bound_fence_result(fallback, request_id)
    return None


def _standalone_refresh(request: Mapping[str, object], hook_deadline: float) -> dict[str, object] | None:
    deadline = min(hook_deadline, time.monotonic() + _TIMEOUT_SECONDS)
    if deadline <= time.monotonic() or not _REFRESH_PLAN_SLOT.acquire(blocking=False):
        return None
    finished = Event()
    answer: dict[str, object] | None = None

    def plan() -> None:
        nonlocal answer
        try:
            answer = runtime_answer(
                _PLANNER["feature"],
                _PLANNER["command"],
                lambda: {**request, "remaining_ms": _remaining_ms(hook_deadline, time.monotonic())},
                deadline=deadline,
                output_limit=_PLANNER["limit"],
                allow_bundled_helper=True,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            pass
        finally:
            _REFRESH_PLAN_SLOT.release()
            finished.set()

    # The launcher owns process cleanup, which can outlast the planner budget.
    # Let it finish off the hook thread. A single slot prevents queued launches.
    context = copy_context()
    try:
        Thread(target=context.run, args=(plan,), name="hol-guard-hook-refresh-plan", daemon=True).start()
    except (OSError, RuntimeError):
        _REFRESH_PLAN_SLOT.release()
        return None
    if not finished.wait(max(0.0, deadline - time.monotonic())) or time.monotonic() > deadline:
        return None
    return answer


def _bound_fence_result(reply: Mapping[str, object] | None, request_id: str) -> dict[str, object] | None:
    result = reply.get("result") if reply is not None else None
    if isinstance(result, dict):
        body = cast(dict[str, object], result)
        if body.get("request_id") == request_id:
            return body
    return None


def _remaining_ms(deadline: float | None, now: float) -> int:
    return max(0, int((deadline - now) * 1000)) if deadline is not None else 0


def native_review_retry_decision(
    *,
    guard_home: Path,
    request_id: str,
    failure_code: str,
    event_name: str,
    elapsed_ms: int,
    remaining_ms: int,
    refreshed_once: bool,
    publisher_enabled: bool,
    snapshot_present: bool,
    snapshot_enforcing: bool,
    generation: object,
    deadline: float | None,
) -> dict[str, object] | None:
    """Ask the resident whether a rejected review may retry or refresh."""

    result = _fence_request(
        guard_home,
        action=_TRANSPORT["actions"].get(event_name, _TRANSPORT["default"]),
        request_id=request_id,
        deadline=deadline,
        failure_code=failure_code,
        event_name=event_name,
        elapsed_ms=elapsed_ms,
        remaining_ms=remaining_ms,
        refreshed_once=refreshed_once,
        publisher_enabled=publisher_enabled,
        snapshot_present=snapshot_present,
        snapshot_enforcing=snapshot_enforcing,
        generation=generation if type(generation) is int else None,
    )
    if result is None:
        return None
    decision = result.get("decision")
    return decision if isinstance(decision, dict) else {"decision": "unavailable"}


@final
class PolicySourceFenceWait:
    """Carry the resident's retry plan through the daemon review callback."""

    def __init__(self, deadline: float | None, *, guard_home: Path) -> None:
        self._deadline = deadline
        self._guard_home = guard_home
        self._started: float | None = None
        self._attempt_deadline = deadline
        self._exhausted = False
        self._request_id = f"policy-fence-wait-{uuid.uuid4().hex}"

    def _call(self, action: str, **fields: object) -> dict[str, object] | None:
        return _fence_request(
            self._guard_home, action=action, request_id=self._request_id, deadline=self._deadline, **fields
        )

    def start(self) -> None:
        if self._started is None:
            self._started = time.monotonic()
            _ = self._call("enter")

    def abort(self) -> None:
        self._exhausted = True

    @property
    def elapsed_ms(self) -> int:
        if self._started is None:
            return 0
        return math.ceil((time.monotonic() - self._started) * 1000)

    def pause(self, *, poll: Mapping[str, object] | None = None, plan_started: float | None = None) -> bool:
        self.start()
        now = time.monotonic() if plan_started is None else plan_started
        remaining_ms = _remaining_ms(self._deadline, now)
        if poll is None:
            result = self._call("wait", elapsed_ms=self.elapsed_ms, remaining_ms=remaining_ms)
            poll_result = result.get("poll") if result is not None else None
            poll = poll_result if isinstance(poll_result, Mapping) else None
        if isinstance(poll, Mapping):
            plan = cast(dict[str, object], poll)
            delay_ms = plan.get("sleep_ms")
            retry_ms = plan.get("retry_by_ms")
            attempt_ms = plan.get("attempt_budget_ms")
            if (
                type(delay_ms) is int
                and type(retry_ms) is int
                and type(attempt_ms) is int
                and 0 < delay_ms <= retry_ms <= attempt_ms <= remaining_ms
            ):
                delay = delay_ms / 1000
                retry_by = now + retry_ms / 1000
                # Apply the relative plan from the time it was requested. A
                # late reply or oversleep cannot extend the native budget.
                if time.monotonic() + delay <= retry_by:
                    time.sleep(delay)
                    if time.monotonic() <= retry_by:
                        self._attempt_deadline = now + attempt_ms / 1000
                        return True
        self._exhausted = True
        return False

    @property
    def attempt_deadline(self) -> float | None:
        return self._attempt_deadline

    @property
    def request_id(self) -> str:
        return self._request_id

    def finish(self) -> None:
        if self._started is not None:
            self._started = None
            _ = self._call("leave", admitted=not self._exhausted)


def _reader(publisher: object, name: str) -> Callable[[], object] | None:
    reader = getattr(publisher, name, None)
    return reader if callable(reader) else None


def published_binding_token(publisher: object, *, deadline: float | None = None) -> str | None:
    """Read the committed policy binding used to compare an unleased review."""

    authority = _reader(publisher, "_committed_control_authority")
    business = _reader(publisher, "_compiled_business_source")
    revision = _reader(publisher, "_current_local_cli_revision")
    if authority is None or business is None or revision is None:
        return None
    try:
        marker = authority() or {}
        source = business()
        cli_revision = revision()
        identity = b"" if source is None else getattr(source, "retained_identity_bytes", None)
        if not isinstance(marker, Mapping) or not isinstance(identity, bytes):
            return None
        guard_home = getattr(publisher, "guard_home", None)
        if not isinstance(guard_home, Path):
            return None
        return native_hook_review_binding(marker, identity, cli_revision, guard_home, deadline=deadline)
    except (NativeGuardStoreUnavailable, OSError, RuntimeError, TypeError, ValueError, KeyError, IndexError):
        # A lost revision read leaves the unleased review without binding
        # proof. The native handoff refuses it before the final spend.
        return None


@contextmanager
def _resident_review_fence(
    *,
    bound: bool,
    event_name: str,
    recording_only: bool,
    guard_home: Path,
    deadline: float | None,
) -> Iterator[tuple[bool | None, bool]]:
    """Exchange a review lease with the resident and report transport state.

    The second tuple item distinguishes an unavailable resident from a live
    resident that declined or could not acquire the lease. The compatibility
    lock is only entered for the former, so a native refusal stays fail-closed.
    """

    remaining_ms = 0 if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
    request_id = f"review-fence-{uuid.uuid4().hex}"
    result = _fence_request(
        guard_home,
        action="review_enter",
        request_id=request_id,
        deadline=deadline,
        bound=bound,
        event_name=event_name,
        recording_only=recording_only,
        remaining_ms=remaining_ms,
    )
    if result is None:
        yield None, False
        return
    fenced = result.get("fenced")
    if fenced is not True:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("native_review_fence_deadline")
        # Eligible callers need a binding comparison on every refusal.
        yield None, True
        return
    try:
        # Older residents could acknowledge a zero-duration lease.
        yield (True if remaining_ms > 0 else None), True
    finally:
        _ = _fence_request(
            guard_home,
            action="review_leave",
            request_id=request_id,
            deadline=None,
        )


@contextmanager
def native_review_fence(
    *,
    policy_snapshot: Mapping[str, object] | None,
    event_name: str,
    recording_only: bool,
    guard_home: Path,
    deadline: float | None,
) -> Iterator[bool | None]:
    """Ask the resident to hold the command-control lease during review."""

    bound = policy_snapshot is not None and (
        policy_snapshot.get("command_extensions_bound") is True
        or isinstance(policy_snapshot.get("command_extensions"), Mapping)
    )
    facts = {"bound": bound, "recording": recording_only, "event": event_name}
    if projected_route(_TRANSPORT["admission"], facts, {}) != "review_enter":
        yield False
        return
    with _resident_review_fence(
        bound=bound,
        event_name=event_name,
        recording_only=recording_only,
        guard_home=guard_home,
        deadline=deadline,
    ) as (fenced, native):
        if native:
            yield fenced
            return
        with native_stdio_lease(_TRANSPORT["lease"], {"guard_home": str(guard_home)}, deadline=deadline) as acquired:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("native_review_fence_deadline")
            yield acquired

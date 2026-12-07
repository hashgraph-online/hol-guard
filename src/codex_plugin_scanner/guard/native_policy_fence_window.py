"""Transport for the resident's policy-source fence wait and accounting."""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import cast, final

from .native_command_control_authority_io import (
    NativeCommandControlAuthorityUnavailableError,
    hold_command_control_authority_lock,
)
from .native_execution import _resident_request
from .native_hook_review_binding import native_hook_review_binding

LEASE_WAIT_SECONDS = 0.25

_WRITE_FEATURE = "hook-policy-fence-window-write-v1"
_WAIT_FEATURE = "hook-policy-fence-window-wait-v1"
_REVIEW_FEATURE = "hook-review-fence-v1"
_REQUEST_SCHEMA = "guard-hook-policy-fence-window-request.v1"
_RESULT_SCHEMA = "guard-hook-policy-fence-window-result.v1"
_TIMEOUT_SECONDS = 0.1

POLICY_SOURCE_FENCE_ERROR = "native_business_source_mutation_in_progress"
POLICY_UPDATE_PENDING_REASON_CODE = "native_policy_update_in_progress"
POLICY_UPDATE_PENDING_REASON = "Guard is finishing a policy update; this action was not run. Retry after 8 seconds."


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
        "schema": _REQUEST_SCHEMA,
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
        if action != "leave" and deadline is not None:
            timeout_seconds = min(timeout_seconds, deadline - time.monotonic())
        if timeout_seconds <= 0:
            return None
        required_feature = _WRITE_FEATURE
        if action == "wait":
            required_feature = _WAIT_FEATURE
        elif action.startswith("review_"):
            required_feature = _REVIEW_FEATURE
        reply = _resident_request(
            operation="hook_policy_fence_window",
            request=request,
            guard_home=canonical_home,
            timeout_seconds=timeout_seconds,
            required_feature=required_feature,
            response_schema=_RESULT_SCHEMA,
            record_resilience=False,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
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
        action="review_decide",
        request_id=request_id,
        deadline=deadline,
        failure_code=failure_code,
        event_name=event_name,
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


def native_review_binding_decision(
    *,
    guard_home: Path,
    fenced: bool | None,
    binding_before: tuple[object, ...] | None,
    binding_after: tuple[object, ...] | None,
    deadline: float | None,
) -> bool | None:
    """Ask the resident whether an unleased review kept its binding."""

    def wire(token: tuple[object, ...] | None) -> list[object] | None:
        if token is None:
            return None
        encoded: list[object] = []
        for value in token:
            if isinstance(value, bytes):
                encoded.append({"hex": value.hex()})
            elif value is None or isinstance(value, (bool, int, float, str)):
                encoded.append(value)
            else:
                return None
        return encoded

    request_id = f"review-binding-{uuid.uuid4().hex}"
    result = _fence_request(
        guard_home,
        action="review_bind",
        request_id=request_id,
        deadline=deadline,
        fenced=fenced,
        binding_before=wire(binding_before),
        binding_after=wire(binding_after),
    )
    if result is None:
        return None
    binding = result.get("binding")
    if not isinstance(binding, dict) or type(binding.get("bound")) is not bool:
        return False
    return bool(binding["bound"])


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

    def pause(self) -> bool:
        if self._started is None:
            self._started = time.monotonic()
            _ = self._call("enter")
        now = time.monotonic()
        remaining_ms = _remaining_ms(self._deadline, now)
        result = self._call("wait", elapsed_ms=math.ceil((now - self._started) * 1000), remaining_ms=remaining_ms)
        poll = result.get("poll") if result is not None else None
        if isinstance(poll, dict):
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


def published_binding_token(publisher: object, *, deadline: float | None = None) -> tuple[object, ...] | None:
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
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, IndexError):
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
        yield None if fenced is None else False, True
        return
    try:
        yield True, True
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
    if not bound or event_name not in {"PreToolUse", "UserPromptSubmit"} or recording_only:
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
        # Compatibility transport for an older installation without the new
        # resident operation. It carries no policy decision and is removed
        # once the minimum resident version includes review fencing.
        remaining = 0.0 if deadline is None else max(0.0, deadline - time.monotonic())
        with ExitStack() as resources:
            try:
                resources.enter_context(
                    hold_command_control_authority_lock(
                        guard_home, timeout_seconds=min(LEASE_WAIT_SECONDS, remaining), shared=True
                    )
                )
            except NativeCommandControlAuthorityUnavailableError:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("native_review_fence_deadline") from None
                yield None
                return
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("native_review_fence_deadline")
            yield True
        return

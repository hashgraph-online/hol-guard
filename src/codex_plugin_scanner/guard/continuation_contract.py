"""Transport-free harness continuation coordination for Cloud Review."""

from __future__ import annotations

import json
import multiprocessing
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import InitVar, dataclass, replace
from datetime import datetime, timezone
from importlib.resources import files
from typing import TYPE_CHECKING, Any, Generic, Literal, TypeVar

from .native_continuation_authority import (
    application_projection,
    continuation_authority,
    offer_dto,
    offer_wire,
    result_dto,
)

if TYPE_CHECKING:
    from .codex_resume import StoreContinuationPlan


class _Cancellation(threading.Event):
    def __init__(self, cancelled: Callable[[], bool]) -> None:
        super().__init__()
        self._cancelled = cancelled

    def is_set(self) -> bool:
        if not super().is_set() and self._cancelled():
            self.set()
        return super().is_set()


ContinuationCapability = Literal["suspended-response", "session-resume", "retry-only", "unsupported"]
ContinuationStatus = Literal[
    "resumed",
    "already_resumed",
    "manual_retry_required",
    "blocked_not_resumed",
    "unsupported",
    "failed",
    "waiting",
]
ContinuationAction = Literal["allow_once", "block"]
CAPABILITY_CONTRACT_VERSION = "guard.harness-continuation.v2"


_ADMITTED_OFFER = object()


@dataclass(frozen=True, slots=True)
class ContinuationOffer:
    """Runtime-reported capability; it never derives continuation from display copy."""

    correlation_id: str
    harness: str
    capability: ContinuationCapability
    original_hook_attached: bool
    wait_deadline: datetime | None = None
    opaque_target_id: str | None = None
    contract_version: str = CAPABILITY_CONTRACT_VERSION

    _admission: InitVar[object] = None

    def __post_init__(self, _admission: object) -> None:
        if _admission is _ADMITTED_OFFER:
            return
        if application_projection("validate_offer", offer=offer_wire(self)).get("valid") is not True:
            raise ValueError("continuation offer validation unavailable")


@dataclass(frozen=True, slots=True)
class ContinuationResult:
    correlation_id: str
    capability: ContinuationCapability
    status: ContinuationStatus
    reason: str
    completed_at: datetime
    evidence_id: str


AttemptSink = Callable[[ContinuationOffer, ContinuationAction, ContinuationResult], None]
FallbackNotifier = Callable[[ContinuationOffer, ContinuationResult], None]
ExecutionPlan = TypeVar("ExecutionPlan")
IsolatedRunner = Callable[[ExecutionPlan, ContinuationOffer, ContinuationAction, float], ContinuationResult]


def _subprocess_plan_worker(
    runner: IsolatedRunner[ExecutionPlan],
    plan: ExecutionPlan,
    offer: ContinuationOffer,
    action: ContinuationAction,
    timeout_seconds: float,
    results: multiprocessing.Queue[ContinuationResult | str],
) -> None:
    """Run a serializable execution plan without inheriting daemon resources."""

    try:
        result = runner(plan, offer, action, timeout_seconds)
        results.put(result)
    except Exception:
        results.put("error")


class ContinuationCoordinator(Generic[ExecutionPlan]):
    """Idempotently records terminal continuation evidence outside a delivery lease."""

    def __init__(
        self,
        *,
        record_attempt: AttemptSink | None = None,
        notify_manual_retry: FallbackNotifier | None = None,
        store_plan: StoreContinuationPlan | None = None,
        isolated_plan: ExecutionPlan | None = None,
        isolated_runner: IsolatedRunner[ExecutionPlan] | None = None,
        attached_hook_waits: bool = False,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._record_attempt = record_attempt
        self._notify_manual_retry = notify_manual_retry
        self._store_plan = store_plan
        self._isolated_plan: ExecutionPlan | None = isolated_plan
        self._isolated_runner: IsolatedRunner[ExecutionPlan] | None = isolated_runner
        self._attached_hook_waits: bool = attached_hook_waits
        self._now: Callable[[], datetime] = now
        self._completed: dict[tuple[str, ContinuationAction, str], ContinuationResult] = {}

    def continue_after_application(
        self,
        offer: ContinuationOffer,
        *,
        action: ContinuationAction,
        timeout_seconds: float,
        cancelled: Callable[[], bool] = lambda: False,
    ) -> ContinuationResult:
        if self._record_attempt is None or self._notify_manual_retry is None:
            raise ValueError("standalone continuation requires attempt and notification handlers")
        if timeout_seconds <= 0:
            raise ValueError("continuation timeout must be positive")
        plan = self._dispatch(offer, action)
        key = (offer.correlation_id, action, plan["identity_hash"])
        previous = self._completed.get(key)
        if previous is not None:
            return previous
        result = self.execute_admitted(
            offer, action=action, timeout_seconds=timeout_seconds, cancelled=cancelled, dispatch=plan
        )
        effects = plan["effects"][result.status]
        self._record_attempt(offer, action, result)
        if effects["cache"]:
            self._completed[key] = result
        if effects["notify"]:
            self._notify_manual_retry(offer, result)
        return result

    def _dispatch(self, offer: ContinuationOffer, action: ContinuationAction) -> dict[str, Any]:
        return application_projection(
            "dispatch",
            offer=offer_wire(offer),
            action=action,
            now=self._now().isoformat(),
            attached_hook_waits=self._attached_hook_waits,
        )

    def execute_admitted(
        self,
        offer: ContinuationOffer,
        *,
        action: ContinuationAction,
        timeout_seconds: float,
        cancelled: Callable[[], bool],
        dispatch: dict[str, Any] | None,
    ) -> ContinuationResult:
        """Execute the plan. The admitting store owns persistence and publication."""
        if timeout_seconds <= 0:
            raise ValueError("continuation timeout must be positive")
        plan = dispatch if dispatch is not None else self._dispatch(offer, action)
        interrupted = (plan["check_cancel"] and cancelled()) or (plan["recheck_cancel"] and cancelled())
        result = result_dto(plan["cancelled" if interrupted else "result"])
        adapter = result is None
        if result is None:
            result = self._run_bounded_adapter(
                offer,
                plan=plan,
                action=action,
                timeout_seconds=timeout_seconds,
                cancelled=cancelled,
            )
        if (result.correlation_id, result.capability) != (plan["correlation_id"], plan["capability"]):
            raise ValueError("continuation adapter returned mismatched evidence")
        effects = plan["effects"].get(result.status)
        if effects is None or (adapter and not effects["adapter"]):
            raise ValueError("continuation adapter returned a non-terminal status")
        return result

    def _run_bounded_adapter(
        self,
        offer: ContinuationOffer,
        *,
        plan: dict[str, Any],
        action: ContinuationAction,
        timeout_seconds: float,
        cancelled: Callable[[], bool],
    ) -> ContinuationResult:
        """Return promptly when an external harness adapter stops responding.

        A non-cooperative adapter runs in an isolated process and is terminated
        at the deadline, so a timeout cannot leak a daemon worker.
        """

        def failure(event: str) -> ContinuationResult:
            evidence = result_dto(plan[event])
            if evidence is None:
                raise ValueError("missing continuation failure evidence")
            return replace(evidence, completed_at=self._now())

        if self._store_plan is not None:
            from .codex_resume import run_store_continuation_plan
            from .native_process_stop_scope import native_process_stop_scope

            outcomes = plan.get("worker_outcomes")
            if outcomes is None:
                # Read the frozen native v1 projection before any possible send.
                data = files("codex_plugin_scanner.guard.contracts").joinpath("continuation-worker-outcomes.v1.json")
                outcomes = json.loads(data.read_text(encoding="utf-8"))
            deadline = time.monotonic() + timeout_seconds
            stop = _Cancellation(cancelled)
            try:
                with native_process_stop_scope(stop):
                    answer = run_store_continuation_plan(
                        self._store_plan,
                        offer,
                        action,
                        timeout_seconds,
                        stop_event=stop,
                        deadline=deadline,
                        preserve_claim=True,
                    )
            except (OSError, RuntimeError, TypeError, ValueError):
                answer = None
            row = outcomes.get(answer.status if answer is not None else "no_reply")
            if row is not None:
                event = row[(int(stop.is_set()) << 1) | int(time.monotonic() >= deadline)]
                if event is not None:
                    return failure(event)
            if answer is None:
                raise ValueError("missing continuation worker evidence")
            return answer

        if self._isolated_plan is None or self._isolated_runner is None:
            return failure("unavailable")
        context = multiprocessing.get_context("spawn")
        result_box: multiprocessing.Queue[ContinuationResult | str] = context.Queue(maxsize=1)

        worker = context.Process(
            target=_subprocess_plan_worker,
            args=(self._isolated_runner, self._isolated_plan, offer, action, timeout_seconds, result_box),
            name="hol-guard-continuation",
        )
        try:
            try:
                worker.start()
            except (AttributeError, OSError, TypeError, ValueError):
                return failure("unavailable")
            deadline = time.monotonic() + timeout_seconds
            while worker.is_alive() and not cancelled() and time.monotonic() < deadline:
                worker.join(min(0.01, max(0.0, deadline - time.monotonic())))
            if worker.is_alive():
                worker.terminate()
                worker.join(1.0)
                if worker.is_alive():
                    worker.kill()
                    worker.join(1.0)
                return failure("cancelled" if cancelled() else "timeout")
            if cancelled():
                return failure("cancelled")
            try:
                result = result_box.get(timeout=0.2)
            except queue.Empty:
                return failure("empty")
            if isinstance(result, str):
                return failure("adapter_error")
            return result
        finally:
            result_box.close()
            result_box.join_thread()


def capability_offer(
    *,
    correlation_id: str,
    harness: str,
    original_hook_attached: bool,
    wait_deadline: datetime | None,
    opaque_target_id: str | None = None,
    session_target_verified: bool = False,
    headless: bool = False,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> ContinuationOffer:
    """Declare only a proven capability; named runtimes without transport downgrade explicitly."""

    payload = continuation_authority(
        "offer",
        correlation_id=correlation_id,
        harness=harness,
        original_hook_attached=original_hook_attached,
        wait_deadline=wait_deadline.isoformat() if wait_deadline is not None else None,
        opaque_target_id=opaque_target_id,
        session_target_verified=session_target_verified,
        headless=headless,
        now=now().isoformat(),
    )
    return offer_dto(payload["offer"])

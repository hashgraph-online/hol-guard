"""Focused Phase 8 continuation-contract tests, independent of Cloud transport."""

from __future__ import annotations

import multiprocessing
from datetime import datetime, timedelta, timezone
from time import monotonic, sleep

import pytest

from codex_plugin_scanner.guard.continuation_contract import (
    ContinuationCoordinator,
    ContinuationOffer,
    ContinuationResult,
    capability_offer,
)
from tests.coverage_ci import under_coverage_scale

CORRELATION_ID = "gcr_018f0a0a-1234-7abc-8def-0123456789ab"
NOW = datetime(2026, 8, 24, tzinfo=timezone.utc)


class FakeAdapter:
    def __init__(self) -> None:
        self.calls: int = 0

    def continue_after_application(
        self, offer: ContinuationOffer, *, action: str, timeout_seconds: float, cancelled: object
    ) -> ContinuationResult:
        self.calls += 1
        assert action == "allow_once"
        assert timeout_seconds == 3
        assert callable(cancelled)
        return ContinuationResult(
            correlation_id=offer.correlation_id,
            capability=offer.capability,
            status="resumed",
            reason="live_hook_response_accepted",
            completed_at=NOW,
            evidence_id="evidence-codex-hook-0001",
        )


class HangingAdapter:
    def continue_after_application(
        self, offer: ContinuationOffer, *, action: str, timeout_seconds: float, cancelled: object
    ) -> ContinuationResult:
        assert callable(cancelled)
        while not cancelled():
            sleep(0.001)
        return ContinuationResult(
            correlation_id=offer.correlation_id,
            capability=offer.capability,
            status="failed",
            reason="worker_cancelled",
            completed_at=NOW,
            evidence_id="evidence-hung-worker-0001",
        )


def _run_test_adapter(
    adapter: FakeAdapter | HangingAdapter,
    offer: ContinuationOffer,
    action: str,
    timeout_seconds: float,
) -> ContinuationResult:
    return adapter.continue_after_application(
        offer,
        action=action,
        timeout_seconds=timeout_seconds,
        cancelled=lambda: False,
    )


def test_codex_live_hook_is_the_only_suspended_response_offer() -> None:
    with pytest.raises(ValueError, match="correlation_id"):
        _ = capability_offer(
            correlation_id="command-job-raw-id",
            harness="codex",
            original_hook_attached=False,
            wait_deadline=None,
        )
    live = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        original_hook_attached=True,
        wait_deadline=NOW + timedelta(seconds=30),
        now=lambda: NOW,
    )
    assert live.capability == "suspended-response"
    assert live.original_hook_attached is True

    expired = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        original_hook_attached=True,
        wait_deadline=NOW - timedelta(seconds=1),
        now=lambda: NOW,
    )
    assert expired.capability == "retry-only"


def test_headless_codex_never_claims_session_resume() -> None:
    offer = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        original_hook_attached=False,
        wait_deadline=None,
        opaque_target_id="codex-thread-opaque-01",
        session_target_verified=True,
        headless=True,
    )
    assert offer.capability == "retry-only"
    assert offer.opaque_target_id is None


@pytest.mark.parametrize("harness", ["pi", "omp", "oh-my-pi", "grok", "openclaw", "hermes"])
def test_unproven_harnesses_explicitly_downgrade_to_retry_only(harness: str) -> None:
    offer = capability_offer(
        correlation_id=CORRELATION_ID,
        harness=harness,
        original_hook_attached=False,
        wait_deadline=None,
    )
    assert offer.capability == "retry-only"


def test_coordinator_records_terminal_evidence_once_and_notifies_manual_retry() -> None:
    offer = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="pi",
        original_hook_attached=False,
        wait_deadline=None,
    )
    attempts: list[ContinuationResult] = []
    notifications: list[ContinuationResult] = []
    adapter = FakeAdapter()
    coordinator = ContinuationCoordinator(
        record_attempt=lambda _offer, _action, result: attempts.append(result),
        notify_manual_retry=lambda _offer, result: notifications.append(result),
        now=lambda: NOW,
    )

    first = coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)
    second = coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)

    assert first is second
    assert first.status == "manual_retry_required"
    assert adapter.calls == 0
    assert attempts == [first]
    assert notifications == [first]


def test_coordinator_proves_live_hook_and_rejects_invalid_opaque_target() -> None:
    adapter = FakeAdapter()
    attempts: list[ContinuationResult] = []
    coordinator = ContinuationCoordinator(
        record_attempt=lambda _offer, _action, result: attempts.append(result),
        notify_manual_retry=lambda _offer, _result: None,
        now=lambda: NOW,
        isolated_plan=adapter,
        isolated_runner=_run_test_adapter,
    )
    offer = ContinuationOffer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        capability="suspended-response",
        original_hook_attached=True,
        wait_deadline=NOW + timedelta(seconds=10),
    )
    result = coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)
    assert result.status == "resumed"
    assert attempts == [result]
    # The untrusted adapter runs in a child process, so parent-local counters
    # cannot be used as execution proof; the returned evidence is authoritative.

    with pytest.raises(ValueError, match="safe opaque"):
        _ = ContinuationOffer(
            correlation_id=CORRELATION_ID,
            harness="codex",
            capability="session-resume",
            original_hook_attached=False,
            opaque_target_id="raw socket path",
        )


def test_failure_evidence_needs_no_second_runtime_call(monkeypatch: pytest.MonkeyPatch) -> None:
    offer = ContinuationOffer(CORRELATION_ID, "codex", "session-resume", False, opaque_target_id="target-1")
    attempts: list[ContinuationResult] = []
    coordinator = ContinuationCoordinator(
        record_attempt=lambda _offer, _action, result: attempts.append(result),
        notify_manual_retry=lambda _offer, _result: None,
        now=lambda: NOW,
    )

    def unavailable(*_args: object, **_kwargs: object) -> None:
        pytest.fail("no validation call after adapter failure")

    def cancel_probe() -> bool:
        monkeypatch.setattr("codex_plugin_scanner.guard.continuation_contract.application_projection", unavailable)
        return False

    result = coordinator.continue_after_application(
        offer, action="allow_once", timeout_seconds=1, cancelled=cancel_probe
    )
    assert attempts == [result]
    assert result.reason == "continuation_adapter_isolation_unavailable"


def test_bounded_adapter_cancels_a_hung_worker_and_records_timeout() -> None:
    adapter = HangingAdapter()
    finished = NOW + timedelta(seconds=1)
    clock = iter((NOW, finished))
    attempts: list[ContinuationResult] = []
    coordinator = ContinuationCoordinator(
        record_attempt=lambda _offer, _action, result: attempts.append(result),
        notify_manual_retry=lambda _offer, _result: None,
        isolated_plan=adapter,
        isolated_runner=_run_test_adapter,
        now=lambda: next(clock),
    )
    offer = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        original_hook_attached=False,
        wait_deadline=None,
        opaque_target_id="codex-thread-opaque-01",
        session_target_verified=True,
    )

    started = monotonic()
    result = coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=0.02)

    assert monotonic() - started < 0.2 * under_coverage_scale(5.0)
    assert result.status == "failed"
    assert result.reason == "continuation_adapter_timeout"
    assert result.completed_at == finished
    assert attempts == [result]
    assert all(child.name != "hol-guard-continuation" for child in multiprocessing.active_children())


def test_failed_attempt_persistence_never_populates_the_in_memory_cache() -> None:
    adapter = FakeAdapter()
    offer = ContinuationOffer(
        correlation_id=CORRELATION_ID,
        harness="codex",
        capability="suspended-response",
        original_hook_attached=True,
        wait_deadline=NOW + timedelta(seconds=10),
    )
    coordinator = ContinuationCoordinator(
        record_attempt=lambda _offer, _action, _result: (_ for _ in ()).throw(RuntimeError("store unavailable")),
        notify_manual_retry=lambda _offer, _result: None,
        now=lambda: NOW,
        isolated_plan=adapter,
        isolated_runner=_run_test_adapter,
    )

    with pytest.raises(RuntimeError, match="store unavailable"):
        coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)
    with pytest.raises(RuntimeError, match="store unavailable"):
        coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)


def test_terminal_evidence_identifiers_are_unique() -> None:
    offer = capability_offer(
        correlation_id=CORRELATION_ID,
        harness="pi",
        original_hook_attached=False,
        wait_deadline=None,
    )
    results: list[ContinuationResult] = []
    for _ in range(2):
        coordinator = ContinuationCoordinator(
            record_attempt=lambda _offer, _action, result: results.append(result),
            notify_manual_retry=lambda _offer, _result: None,
            now=lambda: NOW,
        )
        coordinator.continue_after_application(offer, action="allow_once", timeout_seconds=3)

    assert results[0].evidence_id != results[1].evidence_id

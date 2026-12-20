"""The hook's evidence runs behind its answer, in order, and never silently."""

from __future__ import annotations

import threading
from collections.abc import Callable
from types import SimpleNamespace
from typing import TYPE_CHECKING

from codex_plugin_scanner.guard.resident_evidence_dispatch import (
    HOOK_EVIDENCE_EFFECTS,
    ResidentEvidenceDispatch,
    dispatch_hook_evidence,
    run_resident_evidence,
)

if TYPE_CHECKING:
    from pytest import MonkeyPatch


def test_framed_evidence_leaves_the_compatibility_worker_stopped() -> None:
    dispatch = ResidentEvidenceDispatch()
    host = SimpleNamespace(evidence_dispatch=dispatch)
    effects: list[dict[str, object]] = []
    recorded: list[str] = []

    def record(*, event: str) -> None:
        recorded.append(event)

    effect_context = HOOK_EVIDENCE_EFFECTS.set((effects, True))
    try:
        dispatch_hook_evidence(host, "submit_post_tool_activity", {"event": "PostToolUse"}, record)
        assert effects == [{"method": "submit_post_tool_activity", "fields": {"event": "PostToolUse"}}]
        assert dispatch._thread.ident is None
        assert recorded == []
    finally:
        HOOK_EVIDENCE_EFFECTS.reset(effect_context)
        assert dispatch.stop(timeout_seconds=5.0)


def test_evidence_is_submitted_in_the_order_the_hooks_left_it() -> None:
    dispatch = ResidentEvidenceDispatch()
    recorded: list[int] = []
    try:
        for index in range(50):
            dispatch.run(lambda index=index: recorded.append(index))
        assert dispatch.flush(timeout_seconds=5.0)
    finally:
        assert dispatch.stop(timeout_seconds=5.0)
    assert recorded == list(range(50))


def test_work_runs_off_the_calling_thread() -> None:
    dispatch = ResidentEvidenceDispatch()
    threads: list[int] = []
    try:
        dispatch.run(lambda: threads.append(threading.get_ident()))
        assert dispatch.flush(timeout_seconds=5.0)
    finally:
        assert dispatch.stop(timeout_seconds=5.0)
    assert threads and threads[0] != threading.get_ident()


def test_worker_start_failure_drops_the_record_and_allows_retry(monkeypatch: MonkeyPatch) -> None:
    dispatch = ResidentEvidenceDispatch()
    host = SimpleNamespace(evidence_dispatch=dispatch)
    recorded: list[int] = []

    def fail_start() -> None:
        raise RuntimeError("can't start new thread")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(dispatch._thread, "start", fail_start)
            run_resident_evidence(host, lambda: recorded.append(threading.get_ident()))
            assert recorded == []
            assert dispatch._thread.ident is None

        run_resident_evidence(host, lambda: recorded.append(threading.get_ident()))
        assert dispatch.flush(timeout_seconds=5.0)
        assert recorded == [dispatch._thread.ident]
    finally:
        assert dispatch.stop(timeout_seconds=5.0)


def test_a_full_dispatch_drops_the_record_rather_than_overtaking_the_queue() -> None:
    dispatch = ResidentEvidenceDispatch(max_pending=1)
    held = threading.Event()
    released = threading.Event()
    recorded: list[str] = []
    try:
        dispatch.run(lambda: (held.set(), released.wait(5.0)))
        assert held.wait(5.0)
        dispatch.run(lambda: recorded.append("queued"))
        # The worker is held and the one queue slot is taken. Running this
        # record here would put it in front of the queued one, which is how a
        # post event comes to be written before its own pre event.
        dispatch.run(lambda: recorded.append("dropped"))
        assert recorded == []
    finally:
        released.set()
        assert dispatch.stop(timeout_seconds=5.0)
    assert recorded == ["queued"]


def test_shutdown_cannot_place_its_sentinel_ahead_of_a_submission(monkeypatch: MonkeyPatch) -> None:
    dispatch = ResidentEvidenceDispatch()
    recorded: list[str] = []
    original_put = dispatch._queue.put

    def put(work: Callable[[], object] | None, block: bool = True, timeout: float | None = None) -> None:
        if work is not None:
            # Allow a zero-budget shutdown attempt exactly at the enqueue.
            assert not dispatch.stop(timeout_seconds=0.0)
            assert not dispatch._stopping.is_set()
        original_put(work, block=block, timeout=timeout)

    try:
        monkeypatch.setattr(dispatch._queue, "put", put)
        dispatch.run(lambda: recorded.append("queued"))
    finally:
        assert dispatch.stop(timeout_seconds=5.0)
    assert recorded == ["queued"]


def test_shutdown_drains_a_full_queue_after_its_wait_expires() -> None:
    dispatch = ResidentEvidenceDispatch(max_pending=1)
    held = threading.Event()
    released = threading.Event()
    recorded: list[str] = []
    try:
        dispatch.run(lambda: (held.set(), released.wait(5.0)))
        assert held.wait(5.0)
        dispatch.run(lambda: recorded.append("queued"))
        assert not dispatch.stop(timeout_seconds=0.0)
        dispatch.run(lambda: recorded.append("late"))
        assert recorded == []
    finally:
        released.set()
        assert dispatch.stop(timeout_seconds=5.0)
    assert recorded == ["queued"]


def test_a_stopped_dispatch_still_records_what_it_is_given() -> None:
    dispatch = ResidentEvidenceDispatch()
    assert dispatch.stop(timeout_seconds=5.0)
    recorded: list[str] = []
    dispatch.run(lambda: recorded.append("late"))
    assert recorded == ["late"]


def test_evidence_that_raises_never_reaches_the_caller() -> None:
    dispatch = ResidentEvidenceDispatch()
    reached: list[str] = []

    def explode() -> None:
        raise RuntimeError("the resident refused")

    try:
        dispatch.run(explode)
        dispatch.run(lambda: reached.append("after"))
        assert dispatch.flush(timeout_seconds=5.0)
    finally:
        assert dispatch.stop(timeout_seconds=5.0)
    assert reached == ["after"]


def test_a_host_without_a_dispatch_runs_the_work_inline() -> None:
    recorded: list[str] = []
    run_resident_evidence(SimpleNamespace(), lambda: recorded.append("inline"))
    run_resident_evidence(SimpleNamespace(evidence_dispatch=None), lambda: recorded.append("none"))
    assert recorded == ["inline", "none"]


def test_a_host_with_a_dispatch_hands_the_work_to_it() -> None:
    dispatch = ResidentEvidenceDispatch()
    threads: list[int] = []
    try:
        run_resident_evidence(
            SimpleNamespace(evidence_dispatch=dispatch),
            lambda: threads.append(threading.get_ident()),
        )
        assert dispatch.flush(timeout_seconds=5.0)
    finally:
        assert dispatch.stop(timeout_seconds=5.0)
    assert threads and threads[0] != threading.get_ident()

"""Hidden ``desktop library-call`` and ``desktop library-serve``.

``library-call`` answers one Guard library call in a CLI process: the native
daemon writes ``{"call": name, "args": {...}}`` to standard input and reads
one JSON object back from standard output; see ``library_calls``.

``library-serve`` is the resident form for calls whose state must outlive one
request, such as an extension-control preview's proof awaiting its apply.
The daemon writes one call per line, each with an ``id``, and reads one
answer per line carrying the same ``id``. Calls run side by side on a
bounded pool of workers, so a slow one never holds up the rest, and a call
the daemon has stopped waiting for is dropped before it runs. The process exits when its standard input closes and every
call it started has answered.
"""

from __future__ import annotations

import json
import os
import queue
import re
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from ..contracts.evidence import EVIDENCE_DELIVERY
from ..library_call_deadline import AFTER_LIBRARY_REPLY, LIBRARY_CALL_DEADLINE

# The native daemon sends at most this much: a request body plus its routing.
_REQUEST_LIMIT_BYTES = 2_200_000
# A receipt and its activity can each reach the writer's own request limit.
_WIRE = EVIDENCE_DELIVERY["writer"]["library"]
_EVIDENCE_REQUEST_LIMIT_BYTES: int = _WIRE["frame_limit"]
_DISPATCH: str = _WIRE["dispatch"]
_DISPATCH_BYTES = _DISPATCH.encode("ascii")
_EVIDENCE_SUBMISSION = re.compile(
    rb'^\{"id":\d{1,20},(?:"expires_in_ms":\d{1,9},"accept_hook_evidence":true,)?'
    rb'"call":"' + re.escape(_DISPATCH_BYTES) + rb'","args":'
)
# How many resident calls may run at once; the rest wait in order for a worker.
_RESIDENT_CALL_LIMIT = 32
# Count admitted, queued and currently delivering callback batches together.
_DELIVERY_LIMIT: int = _WIRE["pending"]
# Call bytes read but not yet started. Past this the read loop waits for the
# workers, so a pool that stops making progress cannot grow the queue without
# bound; the daemon bounds its own side and replaces a process that stalls.
_QUEUED_LIMIT_BYTES = 64 * 1024 * 1024
_EXPIRES_IN = re.compile(rb'"expires_in_ms":(\d{1,9})[,}]')
# These handlers share the same hook worker and its writer in `routes.hook_calls`.
_EVIDENCE_CALLS = tuple(_WIRE["calls"])


def _deliver_pending(pending: list[Callable[[], None]]) -> None:
    for submit in pending:
        submit()
    pending.clear()


def run_library_call(guard_home: Path) -> int:
    """Answer the call on stdin; 2 when there is none to answer."""

    from ..library_calls import run_library_call as run
    from .desktop_daemon_workers import wait_for_early_runtime_status

    request = sys.stdin.buffer.read(_REQUEST_LIMIT_BYTES + 1)
    if not request or len(request) > _REQUEST_LIMIT_BYTES:
        return 2
    # The call opens a store, whose first native call needs the runtime status
    # this process started resolving beside its imports.
    wait_for_early_runtime_status()
    pending: list[Callable[[], None]] = []
    reply_context = AFTER_LIBRARY_REPLY.set(pending)
    try:
        result = run(guard_home, request)
    finally:
        AFTER_LIBRARY_REPLY.reset(reply_context)
    try:
        out = sys.stdout.buffer
        out.write(json.dumps(result, separators=(",", ":"), default=str).encode("utf-8"))
        out.flush()
        # The daemon reads to EOF before it accepts the answer.
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    finally:
        _deliver_pending(pending)
    from ..routes.request_host import wait_for_background_work

    wait_for_background_work()
    return 0


def _decode_envelope(request: bytes) -> dict[str, object]:
    try:
        envelope = json.loads(request.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}
    return envelope if isinstance(envelope, dict) else {}


def _is_direct_evidence(envelope: dict[str, object]) -> bool:
    return envelope.get("call") == _DISPATCH and isinstance(envelope.get("args"), dict)


def _direct_evidence_request(request: bytes) -> bool:
    # A JSON string naming this ASCII route must contain the literal name or
    # a Unicode escape. Avoid re-decoding ordinary requests; the actual shared
    # JSON parser, not a byte match, decides whether the exemption applies.
    if _DISPATCH_BYTES not in request and b"\\u" not in request:
        return False
    return _is_direct_evidence(_decode_envelope(request))


def answer_line(guard_home: Path, request: bytes) -> bytes:
    """The answer line for one resident call line, with the call's ``id``."""

    from ..library_calls import run_library_call as run
    from .desktop_daemon_workers import wait_for_early_runtime_status

    # As in run_library_call: the store this call opens needs the runtime status.
    wait_for_early_runtime_status()
    envelope = _decode_envelope(request)
    call_id = envelope.get("id")
    call = envelope.get("call")
    args = envelope.get("args")
    effects: list[dict[str, object]] = []
    if _is_direct_evidence(envelope) and isinstance(args, dict):
        from ..resident_evidence_dispatch import submit_dispatched_evidence

        submit_dispatched_evidence(guard_home, args)
        result = {"ok": None}
    elif envelope.get("accept_hook_evidence") is True and call in _EVIDENCE_CALLS:
        from ..resident_evidence_dispatch import HOOK_EVIDENCE_EFFECTS

        scope = HOOK_EVIDENCE_EFFECTS.set((effects, envelope.get("accept_edge_facts") == _WIRE["facts"]))
        try:
            result = run(guard_home, request)
        finally:
            HOOK_EVIDENCE_EFFECTS.reset(scope)
    else:
        result = run(guard_home, request)
    if isinstance(call_id, int) and not isinstance(call_id, bool):
        result = {"id": call_id, **result}
    line = json.dumps(result, separators=(",", ":"), default=str) + "\n"
    if not effects:
        return line.encode("utf-8")
    frames: list[bytes] = []
    refused_evidence = False
    for effect in effects:
        try:
            frame = json.dumps(
                {"hook_evidence": effect},
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            encoded = frame.encode("utf-8", errors="backslashreplace") + b"\n"
        except (TypeError, ValueError, RecursionError):
            refused_evidence = True
            continue
        if len(encoded) <= _EVIDENCE_REQUEST_LIMIT_BYTES:
            frames.append(encoded)
        else:
            refused_evidence = True
    # Keep encodable effects in order, but never release a settled verdict
    # whose owed evidence could not cross the frame boundary.
    frames.append(_worker_failure_line(request, _WIRE["refusal"]) if refused_evidence else line.encode("utf-8"))
    return b"".join(frames)


def _worker_failure_line(request: bytes, message: str = "worker_failed") -> bytes:
    """Return a bounded answer when a resident worker raises unexpectedly."""

    try:
        call_id = json.loads(request.decode("utf-8")).get("id")
    except (UnicodeDecodeError, ValueError, AttributeError, RecursionError):
        call_id = None
    result: dict[str, object] = {
        "error": {
            "type": "LibraryWorkerError",
            "message": message,
            "kind": "library_worker",
        }
    }
    if isinstance(call_id, int) and not isinstance(call_id, bool):
        result = {"id": call_id, **result}
    return (json.dumps(result, separators=(",", ":")) + "\n").encode("utf-8")


def _expires_at(request: bytes, received: float) -> float | None:
    """The monotonic time the daemon stops waiting for ``request``'s answer.

    The daemon writes ``expires_in_ms`` near the start of each line, ahead of
    the arguments, so it is found without decoding the whole call.
    """

    match = _EXPIRES_IN.search(request, 0, 128)
    if match is None:
        return None
    return received + int(match.group(1)) / 1000


def serve_lines(guard_home: Path, read_line: Callable[[], bytes], write: Callable[[bytes], None]) -> int:
    """Run every call line ``read_line`` returns on a pool of worker threads.

    The read loop never waits for a free worker: a burst of calls queues
    here rather than in the pipe, so the daemon's writes never stall behind
    a busy pool. A call still queued when the daemon has stopped waiting for
    it is dropped unrun, so a burst cannot leave the pool working through
    answers nobody will read while live calls wait behind them. The queue
    holds at most ``_QUEUED_LIMIT_BYTES`` of call lines.
    """

    write_lock = threading.Lock()
    room = threading.Condition()
    queued_bytes = 0
    calls: queue.SimpleQueue[tuple[bytes, float | None] | None] = queue.SimpleQueue()
    workers: list[threading.Thread] = []

    deliveries: queue.SimpleQueue[tuple[threading.Event, list[Callable[[], None]]] | None] = queue.SimpleQueue()
    slots = threading.BoundedSemaphore(_DELIVERY_LIMIT)
    drain_lock = threading.Lock()

    def _report_failure(event: str, error: BaseException) -> None:
        try:
            from ..runtime_health.background_diagnostics import failure_detail, record_background_event

            record_background_event(event, failure_detail(error))
        except BaseException:
            pass

    def _report_delivery_failure(event: str, detail: str) -> None:
        try:
            from ..runtime_health.background_diagnostics import record_background_event

            record_background_event(event, detail)
        except BaseException:
            pass

    def _drain() -> None:
        while (batch := deliveries.get()) is not None:
            ready, actions = batch
            try:
                ready.wait()
                for submit in actions:
                    try:
                        submit()
                    except BaseException:
                        # One failed callback must not strand this batch or later replies.
                        _report_delivery_failure("library_delivery_failed", "callback_failed")
            finally:
                actions.clear()
                slots.release()

    drain: threading.Thread | None = None

    def _admit() -> bool:
        nonlocal drain
        if not slots.acquire(blocking=False):
            return False
        try:
            with drain_lock:
                if drain is None:
                    worker = threading.Thread(target=_drain, name="guard-library-delivery", daemon=True)
                    worker.start()
                    drain = worker
        except RuntimeError:
            slots.release()
            _report_delivery_failure("library_delivery_unavailable", "drain_start_failed")
            return False
        return True

    def _failure_reply(request: bytes) -> None:
        try:
            with write_lock:
                write(_worker_failure_line(request))
        except BaseException:
            pass

    def _work() -> None:
        while True:
            item = calls.get()
            if item is None:
                return
            request, expires_at = item
            _taken(len(request))
            if expires_at is not None and time.monotonic() >= expires_at:
                continue
            # Already-settled evidence is sent straight to the writer, not
            # scheduled as an after-reply callback. It must not be rejected
            # because the legacy callback queue cannot admit new work.
            direct_evidence = _direct_evidence_request(request)
            # All other handlers reserve before they can produce effects.
            if not direct_evidence and not _admit():
                if expires_at is None or time.monotonic() < expires_at:
                    _failure_reply(request)
                continue
            if expires_at is not None and time.monotonic() >= expires_at:
                if not direct_evidence:
                    slots.release()
                continue
            pending: list[Callable[[], None]] = []
            ready = threading.Event()
            reserved = False
            reply_context = AFTER_LIBRARY_REPLY.set(None if direct_evidence else pending)
            token = LIBRARY_CALL_DEADLINE.set(expires_at)
            try:
                line = None
                try:
                    line = answer_line(guard_home, request)
                except OSError:
                    pass
                except BaseException as error:
                    _report_failure("library_worker_failed", error)
                    line = _worker_failure_line(request)
                with write_lock:
                    if pending:
                        # Each queued batch already owns a slot; no capacity wait
                        # under the reply lock, and queue order is reply-attempt order.
                        deliveries.put((ready, pending))
                        reserved = True
                    if line is not None:
                        write(line)
            except OSError:
                pass
            except BaseException as error:
                _report_failure("library_worker_failed", error)
                _failure_reply(request)
            finally:
                LIBRARY_CALL_DEADLINE.reset(token)
                AFTER_LIBRARY_REPLY.reset(reply_context)
                if not direct_evidence and not reserved:
                    slots.release()
                ready.set()

    def _taken(size: int) -> None:
        nonlocal queued_bytes
        with room:
            queued_bytes -= size
            room.notify()

    status = 0
    while True:
        request = read_line()
        if not request:
            break
        limit = _EVIDENCE_REQUEST_LIMIT_BYTES if _EVIDENCE_SUBMISSION.match(request) else _REQUEST_LIMIT_BYTES
        if len(request) > limit:
            # The daemon never sends a line this long; the stream is not one
            # this loop can stay in step with.
            status = 2
            break
        received = time.monotonic()
        with room:
            while queued_bytes and queued_bytes + len(request) > _QUEUED_LIMIT_BYTES:
                _ = room.wait()
            queued_bytes += len(request)
        calls.put((request, _expires_at(request, received)))
        if len(workers) < _RESIDENT_CALL_LIMIT:
            worker = threading.Thread(target=_work, daemon=True)
            worker.start()
            workers.append(worker)
    for _ in workers:
        calls.put(None)
    for worker in workers:
        worker.join()
    if drain is not None:
        deliveries.put(None)
        drain.join()
    return status


def serve_library_calls(guard_home: Path) -> int:
    """Answer the calls on stdin, one per line, until it closes."""

    from ..runtime_health.background_diagnostics import install_sink, release_sink
    from ..runtime_health.diagnostics import BackgroundLogWriter

    source = sys.stdin.buffer
    out = sys.stdout.buffer

    def _write(line: bytes) -> None:
        out.write(line)
        out.flush()

    # The extension-control service and the catalog tick run in this process;
    # their background failures reach daemon.log only through these sinks.
    writer = BackgroundLogWriter(guard_home)
    install_sink(writer.error, notice=writer.notice, finish=writer.close)
    try:
        return serve_lines(guard_home, lambda: source.readline(_EVIDENCE_REQUEST_LIMIT_BYTES + 1), _write)
    finally:
        release_sink(writer.error)
        _ = writer.close()


__all__ = ["answer_line", "run_library_call", "serve_library_calls", "serve_lines"]

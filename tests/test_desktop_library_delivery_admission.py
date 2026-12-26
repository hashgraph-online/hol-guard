"""Resident callback admission, ordering, and failure isolation."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from codex_plugin_scanner.guard.cli import desktop_library_call


def _line(call_id: int, *, expires_in_ms: int | None = None) -> bytes:
    head = f'{{"id":{call_id},'
    if expires_in_ms is not None:
        head += f'"expires_in_ms":{expires_in_ms},'
    return (head + '"call":"test.call","args":{}}\n').encode()


def test_full_delivery_queue_refuses_unstarted_handler_and_releases_capacity(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY

    first_started = threading.Event()
    refused = threading.Event()
    release = threading.Event()
    delivered = threading.Event()
    ran: list[int] = []
    order: list[tuple[str, int]] = []

    def answer(_home, request):
        number = json.loads(request)["id"]
        ran.append(number)
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None

        def submit():
            if number == 1:
                first_started.set()
                assert release.wait(timeout=5)
            order.append(("delivered", number))
            if number == 2:
                delivered.set()

        actions.append(submit)
        return json.dumps({"id": number, "ok": None}).encode()

    def read():
        yield _line(1)
        assert first_started.wait(timeout=5)
        yield _line(2)
        yield _line(3)
        assert refused.wait(timeout=5)
        release.set()
        assert delivered.wait(timeout=5)
        yield _line(4)
        yield b""

    def write(line):
        value = json.loads(line)
        number = value["id"]
        if number == 3:
            assert value == json.loads(desktop_library_call._worker_failure_line(_line(3)))
            order.append(("refused", number))
            refused.set()
        else:
            assert value == {"id": number, "ok": None}
            order.append(("reply", number))

    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    monkeypatch.setattr(desktop_library_call, "_DELIVERY_LIMIT", 2)
    lines = read()
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), write) == 0
    assert ran == [1, 2, 4]
    assert order == [
        ("reply", 1),
        ("reply", 2),
        ("refused", 3),
        ("delivered", 1),
        ("delivered", 2),
        ("reply", 4),
        ("delivered", 4),
    ]


def test_failed_drain_start_refuses_before_running_and_retries_admission(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY
    from codex_plugin_scanner.guard.runtime_health import background_diagnostics

    original_start = threading.Thread.start
    failed = False
    ran: list[int] = []
    written: list[bytes] = []
    order: list[str] = []
    events: list[tuple[str, str]] = []

    def start(thread):
        nonlocal failed
        if thread.name == "guard-library-delivery" and not failed:
            failed = True
            raise RuntimeError("fixture start failure")
        original_start(thread)

    def answer(_home, request):
        ran.append(json.loads(request)["id"])
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None
        actions.append(lambda: order.append("delivered"))
        return request

    def write(line):
        written.append(line)
        order.append("reply")

    def record(event, detail):
        events.append((event, detail))
        return False

    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(background_diagnostics, "record_background_event", record)
    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_DELIVERY_LIMIT", 1)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    lines = iter([_line(1), _line(2), b""])
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), write) == 0
    assert ran == [2]
    assert written == [desktop_library_call._worker_failure_line(_line(1)), _line(2)]
    assert events == [("library_delivery_unavailable", "drain_start_failed")]
    assert order == ["reply", "reply", "delivered"]


def test_callback_failure_does_not_strand_batch_or_later_delivery(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY
    from codex_plugin_scanner.guard.runtime_health import background_diagnostics

    order: list[tuple[str, int]] = []
    events: list[tuple[str, str]] = []

    def answer(_home, request):
        number = json.loads(request)["id"]
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None

        def fail():
            order.append(("failed", number))
            raise RuntimeError("SYNTHETIC_REQUEST_DATA_DO_NOT_LOG")

        if number == 1:
            actions.append(fail)
        actions.append(lambda: order.append(("delivered", number)))
        return request

    def record(event, detail):
        events.append((event, detail))
        return False

    monkeypatch.setattr(background_diagnostics, "record_background_event", record)
    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    lines = iter([_line(1), _line(2), b""])
    assert desktop_library_call.serve_lines(
        tmp_path, lambda: next(lines), lambda line: order.append(("reply", json.loads(line)["id"]))
    ) == 0
    assert events == [("library_delivery_failed", "callback_failed")]
    assert "SYNTHETIC_REQUEST_DATA_DO_NOT_LOG" not in repr(events)
    assert [entry for entry in order if entry[0] != "reply"] == [
        ("failed", 1),
        ("delivered", 1),
        ("delivered", 2),
    ]
    assert order.index(("reply", 1)) < order.index(("failed", 1))
    assert order.index(("reply", 2)) < order.index(("delivered", 2))


def test_admission_rechecks_deadline_and_releases_expired_slot(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    original_start = threading.Thread.start
    now = [0.0]
    ran: list[int] = []
    written: list[bytes] = []

    def start(thread):
        if thread.name == "guard-library-delivery":
            now[0] = 1.0
        original_start(thread)

    def answer(_home, request):
        ran.append(json.loads(request)["id"])
        return request

    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(desktop_library_call, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_DELIVERY_LIMIT", 1)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    lines = iter([_line(1, expires_in_ms=1), _line(2), b""])
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), written.append) == 0
    assert ran == [2]
    assert written == [_line(2)]


def test_resident_reply_failure_still_drains_pending_in_order(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY

    order: list[tuple[str, int]] = []

    def answer(_home, request):
        number = json.loads(request)["id"]
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None
        actions.append(lambda: order.append(("delivered", number)))
        if number == 2:
            raise RuntimeError("fixture handler error")
        return request

    def write(line):
        value = json.loads(line)
        number = value["id"]
        order.append(("write", number))
        if number == 1:
            raise BrokenPipeError
        assert value == json.loads(desktop_library_call._worker_failure_line(_line(2)))

    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    lines = iter([_line(1), _line(2), b""])
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), write) == 0
    assert [entry for entry in order if entry[0] == "delivered"] == [("delivered", 1), ("delivered", 2)]
    assert order.index(("write", 1)) < order.index(("delivered", 1))
    assert order.index(("write", 2)) < order.index(("delivered", 2))


def _evidence_line(call_id: int) -> bytes:
    return (
        json.dumps(
            {
                "id": call_id,
                "call": "hook.dispatch_evidence",
                "args": {
                    "method": "submit_post_tool_activity",
                    "fields": {"harness": "codex", "event": "PostToolUse", "payload": {"fixture": True}},
                },
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )


def test_settled_evidence_bypasses_saturated_callback_capacity(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard.cli import desktop_daemon_workers
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY
    from codex_plugin_scanner.guard.routes import hook_calls

    release = threading.Event()
    first_started = threading.Event()
    last_refused = threading.Event()
    order: list[str] = []
    answers: dict[int, dict[str, object]] = {}
    actual_answer = desktop_library_call.answer_line

    def submit(**fields):
        assert fields == {"harness": "codex", "event": "PostToolUse", "payload": {"fixture": True}}
        assert AFTER_LIBRARY_REPLY.get() is None
        assert not release.is_set()
        order.append("direct evidence")

    writer = SimpleNamespace(
        submit_hook_edge_evidence=lambda **_: None,
        submit_post_tool_edge_evidence=lambda **_: None,
        submit_post_tool_activity=submit,
    )
    monkeypatch.setitem(
        hook_calls._SERVERS, str(tmp_path), SimpleNamespace(hook_worker=SimpleNamespace(activity_writer=writer))
    )
    monkeypatch.setattr(desktop_daemon_workers, "wait_for_early_runtime_status", lambda: None)

    def answer(home, request):
        number = json.loads(request)["id"]
        if number == 1:
            actions = AFTER_LIBRARY_REPLY.get()
            assert actions is not None

            def slow():
                first_started.set()
                assert release.wait(timeout=5)
                order.append("legacy evidence")

            actions.append(slow)
            return json.dumps({"id": number, "ok": None}).encode()
        assert number in (2, 3), "a non-direct request bypassed admission"
        return actual_answer(home, request)

    def read():
        yield _line(1)
        assert first_started.wait(timeout=5)
        yield _evidence_line(2)
        # An escaped JSON route still names the same direct operation.
        yield _evidence_line(3).replace(b"hook.dispatch_evidence", b"hook\\u002edispatch_evidence")
        # The last duplicate key wins in the real parser; this is not dispatch.
        yield b'{"id":4,"call":"hook.dispatch_evidence","args":{},"call":"test.call"}\n'
        yield b'{"id":5,"call":"hook.dispatch_evidence","args":[]}\n'
        assert last_refused.wait(timeout=5)
        release.set()
        yield b""

    def write(line):
        value = json.loads(line)
        answers[value["id"]] = value
        order.append(f"reply {value['id']}")
        if value["id"] == 5:
            last_refused.set()

    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    monkeypatch.setattr(desktop_library_call, "_DELIVERY_LIMIT", 1)
    lines = read()
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), write) == 0
    assert answers[2] == {"id": 2, "ok": None}
    assert answers[3] == {"id": 3, "ok": None}
    for number in (4, 5):
        assert answers[number] == json.loads(desktop_library_call._worker_failure_line(_line(number)))
    assert order == [
        "reply 1",
        "direct evidence",
        "reply 2",
        "direct evidence",
        "reply 3",
        "reply 4",
        "reply 5",
        "legacy evidence",
    ]


def test_direct_evidence_needs_no_callback_drain_start(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import resident_evidence_dispatch
    from codex_plugin_scanner.guard.cli import desktop_daemon_workers
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY

    original_start = threading.Thread.start
    starts: list[str] = []
    submitted: list[dict[str, object]] = []
    written: list[bytes] = []

    def start(thread):
        if thread.name == "guard-library-delivery":
            starts.append(thread.name)
            raise RuntimeError("callback drain unavailable")
        original_start(thread)

    def submit(_home, args):
        assert AFTER_LIBRARY_REPLY.get() is None
        submitted.append(args)

    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(desktop_daemon_workers, "wait_for_early_runtime_status", lambda: None)
    monkeypatch.setattr(resident_evidence_dispatch, "submit_dispatched_evidence", submit)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    # The direct route does not start the unavailable drain, even when the
    # envelope repeats its call key and the final value names dispatch.
    direct = _evidence_line(1).replace(b'"call":', b'"call":"test.call","call":', 1)
    lines = iter([direct, _line(2), b""])
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), written.append) == 0
    assert starts == ["guard-library-delivery"]
    assert submitted == [
        {
            "method": "submit_post_tool_activity",
            "fields": {"harness": "codex", "event": "PostToolUse", "payload": {"fixture": True}},
        }
    ]
    assert [json.loads(line) for line in written] == [
        {"id": 1, "ok": None},
        json.loads(desktop_library_call._worker_failure_line(_line(2))),
    ]


def test_direct_evidence_admission_matches_the_actual_envelope() -> None:
    is_direct = desktop_library_call._direct_evidence_request
    for request in (
        b'{"call":"hook.dispatch_evidence","args":{}}',
        b'{"args":{},"\\u0063all":"hook\\u002edispatch_evidence"}',
        b'{"call":"test.call","call":"hook.dispatch_evidence","args":{}}',
    ):
        assert is_direct(request)
    for request in (
        b'{"call":"test.call","args":{"value":"hook.dispatch_evidence"}}',
        b'{"call":"hook.dispatch_evidence","call":"test.call","args":{}}',
        b'{"call":"hook.dispatch_evidence","args":{},"args":[]}',
        b'{"call":"hook.dispatch_evidence","args":{}',
        b'["hook.dispatch_evidence",{}]',
        b'{"call":"hook.dispatch_evidence","args":null}',
    ):
        assert not is_direct(request)

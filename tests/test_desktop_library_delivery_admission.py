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



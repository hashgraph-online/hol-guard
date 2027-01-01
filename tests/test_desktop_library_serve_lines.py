"""The resident library process keeps reading calls while its workers are busy."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from codex_plugin_scanner.guard.cli import desktop_library_call


def _line(call_id: int, *, expires_in_ms: int | None = None) -> bytes:
    head = f'{{"id":{call_id},'
    if expires_in_ms is not None:
        head += f'"expires_in_ms":{expires_in_ms},'
    return (head + '"call":"test.call","args":{}}\n').encode()


def test_reading_never_waits_for_a_free_worker(monkeypatch, tmp_path: Path) -> None:
    release = threading.Event()
    started: list[bytes] = []

    def _answer(_guard_home: Path, request: bytes) -> bytes:
        started.append(request)
        release.wait(10)
        call_id = json.loads(request)["id"]
        return json.dumps({"id": call_id, "ok": None}).encode() + b"\n"

    monkeypatch.setattr(desktop_library_call, "answer_line", _answer)
    total = desktop_library_call._RESIDENT_CALL_LIMIT * 4
    lines = [_line(index) for index in range(total)]
    read = 0
    all_read = threading.Event()

    def _read_line() -> bytes:
        nonlocal read
        if read == len(lines):
            all_read.set()
            release.wait(10)
            return b""
        read += 1
        return lines[read - 1]

    written: list[bytes] = []
    serving = threading.Thread(
        target=desktop_library_call.serve_lines, args=(tmp_path, _read_line, written.append), daemon=True
    )
    serving.start()
    # Every worker is held, yet the loop has read every line.
    assert all_read.wait(5)
    assert len(started) <= desktop_library_call._RESIDENT_CALL_LIMIT
    release.set()
    serving.join(10)
    assert not serving.is_alive()
    assert sorted(json.loads(line)["id"] for line in written) == list(range(total))


def test_a_call_whose_caller_gave_up_is_dropped_unrun(monkeypatch, tmp_path: Path) -> None:
    ran: list[int] = []

    def _answer(_guard_home: Path, request: bytes) -> bytes:
        call_id = json.loads(request)["id"]
        ran.append(call_id)
        return json.dumps({"id": call_id, "ok": None}).encode() + b"\n"

    monkeypatch.setattr(desktop_library_call, "answer_line", _answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    gate = threading.Event()
    original = desktop_library_call.answer_line

    def _first_blocks(guard_home: Path, request: bytes) -> bytes:
        if json.loads(request)["id"] == 1:
            gate.wait(10)
        return original(guard_home, request)

    monkeypatch.setattr(desktop_library_call, "answer_line", _first_blocks)
    lines = iter([_line(1), _line(2, expires_in_ms=1), _line(3, expires_in_ms=60_000), _line(4)])

    def _read_line() -> bytes:
        line = next(lines, b"")
        if not line:
            time.sleep(0.05)
            gate.set()
        return line

    written: list[bytes] = []
    assert desktop_library_call.serve_lines(tmp_path, _read_line, written.append) == 0
    assert ran == [1, 3, 4]
    assert [json.loads(line)["id"] for line in written] == [1, 3, 4]


def test_the_deadline_is_read_from_the_head_of_the_line() -> None:
    assert desktop_library_call._expires_at(_line(1, expires_in_ms=2500), 10.0) == 12.5
    assert desktop_library_call._expires_at(_line(1), 10.0) is None
    buried = b'{"id":1,"call":"x","args":{"pad":"' + b"y" * 200 + b'","expires_in_ms":5}}\n'
    assert desktop_library_call._expires_at(buried, 10.0) is None


def test_the_read_loop_waits_once_the_queue_is_full(monkeypatch, tmp_path: Path) -> None:
    release = threading.Event()

    def _answer(_guard_home: Path, request: bytes) -> bytes:
        release.wait(10)
        return json.dumps({"id": json.loads(request)["id"], "ok": None}).encode() + b"\n"

    monkeypatch.setattr(desktop_library_call, "answer_line", _answer)
    monkeypatch.setattr(desktop_library_call, "_RESIDENT_CALL_LIMIT", 1)
    line_size = len(_line(0))
    monkeypatch.setattr(desktop_library_call, "_QUEUED_LIMIT_BYTES", line_size * 2)
    lines = [_line(index) for index in range(8)]
    read = 0

    def _read_line() -> bytes:
        nonlocal read
        if read == len(lines):
            return b""
        read += 1
        return lines[read - 1]

    serving = threading.Thread(target=desktop_library_call.serve_lines, args=(tmp_path, _read_line, lambda _line: None))
    serving.start()
    time.sleep(0.3)
    # One call is running and two wait in the queue; the read loop holds the
    # fourth line until a worker takes one.
    held = read
    release.set()
    serving.join(10)
    assert not serving.is_alive()
    assert held <= 4
    assert read == len(lines)


def test_a_deeply_nested_call_line_is_answered_as_invalid(tmp_path: Path) -> None:
    request = b"[" * 100_000 + b"]" * 100_000 + b"\n"

    answer = json.loads(desktop_library_call.answer_line(tmp_path, request))

    assert answer == {"error": {"type": "LibraryCallError", "message": "invalid_request", "kind": "library_call"}}


def test_edge_facts_require_negotiation_and_are_scoped_to_the_call(monkeypatch, tmp_path: Path) -> None:
    from unittest.mock import Mock

    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.hook_review.hook_worker_native_evidence import (
        submit_edge_receipt,
        submit_post_tool_edge,
    )

    host = Mock()

    def review(_store, _args):
        submit_edge_receipt(host, {"decision_id": "pre"}, recorded=True)
        submit_post_tool_edge(
            host,
            harness="codex",
            payload={"tool": "read"},
            receipt={"decision_id": "post"},
            receipt_recorded=True,
            activity_recorded=False,
            discovery_recorded=True,
            write=True,
        )
        return {"continue": True}

    monkeypatch.setitem(library_calls.REGISTRY, "hook.review", review)
    legacy = _line(2).replace(b"test.call", b"hook.review").replace(b'"call"', b'"accept_hook_evidence":true,"call"')
    modern = legacy.replace(b'"call"', b'"accept_edge_facts":"fields-v1","call"')
    pre, post, answer = desktop_library_call.answer_line(tmp_path, modern).splitlines()
    assert pre == (
        b'{"hook_evidence":{"edge":"pre","fields":{"receipt_recorded":true,"activity_recorded":false,'
        b'"activity":null,"receipt":{"decision_id":"pre"}}}}'
    )
    assert post == (
        b'{"hook_evidence":{"edge":"post","fields":{"payload":{"tool":"read"},"receipt":null,'
        b'"harness":"codex","discovery_recorded":true}}}'
    )
    previous = legacy.replace(b'"call"', b'"accept_edge_facts":true,"call"')
    for request in (previous, legacy):
        effect, old_answer = desktop_library_call.answer_line(tmp_path, request).splitlines()
        assert json.loads(effect)["hook_evidence"]["method"] == "submit_post_tool_edge_evidence"
        assert post.split(b',"fields":', 1)[1] == effect.split(b',"fields":', 1)[1]
        assert old_answer == answer
    assert not host.mock_calls


def test_oversized_evidence_does_not_release_the_settled_verdict(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.resident_evidence_dispatch import (
        HOOK_EVIDENCE_EFFECTS,
    )

    def run(_home, _request):
        context = HOOK_EVIDENCE_EFFECTS.get()
        assert context is not None
        context[0].extend(
            [
                {
                    "method": "submit_hook_edge_evidence",
                    "fields": {"receipt": {"decision_id": "small"}},
                },
                {
                    "method": "submit_hook_edge_evidence",
                    "fields": {"receipt": {"decision_id": "x" * 2048}},
                },
            ]
        )
        return {"ok": {"policy_action": "allow"}}

    monkeypatch.setattr(library_calls, "run_library_call", run)
    monkeypatch.setattr(desktop_library_call, "_EVIDENCE_REQUEST_LIMIT_BYTES", 1024)
    request = _line(4).replace(b"test.call", b"hook.review").replace(b'"call"', b'"accept_hook_evidence":true,"call"')
    frame, answer = desktop_library_call.answer_line(tmp_path, request).splitlines()
    assert json.loads(frame)["hook_evidence"]["fields"]["receipt"]["decision_id"] == "small"
    assert json.loads(answer) == {
        "id": 4,
        "error": {
            "type": "LibraryWorkerError",
            "message": "evidence_not_admitted",
            "kind": "library_worker",
        },
    }


def test_failed_single_reply_still_delivers_pending_work(monkeypatch, tmp_path: Path) -> None:
    import io
    from types import SimpleNamespace

    import pytest

    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY

    order = []

    def run(_home, _request):
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None
        actions.append(lambda: order.append("delivered"))
        return {"ok": None}

    def broken(_line):
        order.append("write")
        raise BrokenPipeError

    monkeypatch.setattr(library_calls, "run_library_call", run)
    streams = SimpleNamespace(
        stdin=SimpleNamespace(buffer=io.BytesIO(_line(1))),
        stdout=SimpleNamespace(buffer=SimpleNamespace(write=broken)),
    )
    monkeypatch.setattr(desktop_library_call, "sys", streams)
    with pytest.raises(BrokenPipeError):
        desktop_library_call.run_library_call(tmp_path)
    assert order == ["write", "delivered"]


def test_delayed_pre_submission_cannot_be_overtaken_by_post(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.library_call_deadline import AFTER_LIBRARY_REPLY

    pre_written = threading.Event()
    post_written = threading.Event()
    order = []

    def answer(_home, request):
        number = json.loads(request)["id"]
        actions = AFTER_LIBRARY_REPLY.get()
        assert actions is not None

        def submit():
            if number == 1:
                post_written.wait(timeout=2)
            order.append(number)

        actions.append(submit)
        return request

    def read():
        yield _line(1)
        assert pre_written.wait(timeout=2)
        yield _line(2)
        yield b""

    def write(line):
        (pre_written if json.loads(line)["id"] == 1 else post_written).set()

    monkeypatch.setattr(desktop_library_call, "answer_line", answer)
    lines = read()
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), write) == 0
    assert post_written.is_set()
    assert order == [1, 2]


def test_older_daemon_receives_reply_before_linked_evidence(monkeypatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.resident_evidence_dispatch import dispatch_hook_evidence

    order: list[str] = []

    def review(_store, _args):
        for event in ("receipt", "activity"):
            dispatch_hook_evidence("submit_post_tool_activity", {"event": event}, lambda **k: order.append(k["event"]))
        return "settled"

    monkeypatch.setitem(library_calls.REGISTRY, "hook.review", review)
    lines = iter([_line(1).replace(b"test.call", b"hook.review"), b""])
    desktop_library_call.serve_lines(tmp_path, lambda: next(lines), lambda line: order.append(json.loads(line)["ok"]))
    assert order == ["settled", "receipt", "activity"]


def test_evidence_is_framed_only_for_a_daemon_that_accepts_it(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.resident_evidence_dispatch import dispatch_hook_evidence
    from codex_plugin_scanner.guard.routes import hook_calls

    submitted: list[dict[str, object]] = []

    def review(_store, _args):
        dispatch_hook_evidence(
            "submit_post_tool_activity", {"event": "PostToolUse"}, lambda **fields: submitted.append(fields)
        )
        return {"answer": {"continue": True}}

    monkeypatch.setitem(library_calls.REGISTRY, "hook.review", review)
    ordinary = desktop_library_call.answer_line(tmp_path, _line(1).replace(b"test.call", b"hook.review"))
    assert json.loads(ordinary) == {"id": 1, "ok": {"answer": {"continue": True}}}
    assert submitted == [{"event": "PostToolUse"}]

    framed = _line(2).replace(b"test.call", b"hook.review").replace(b'"call"', b'"accept_hook_evidence":true,"call"')
    effect, answer = desktop_library_call.answer_line(tmp_path, framed).splitlines()
    assert json.loads(effect) == {
        "hook_evidence": {"method": "submit_post_tool_activity", "fields": {"event": "PostToolUse"}},
    }
    assert json.loads(answer) == {"id": 2, "ok": {"answer": {"continue": True}}}
    assert submitted == [{"event": "PostToolUse"}]

    writer = SimpleNamespace(
        submit_hook_edge_evidence=lambda **_: None,
        submit_post_tool_edge_evidence=lambda **_: None,
        submit_post_tool_activity=lambda **fields: submitted.append(fields),
    )
    server = SimpleNamespace(hook_worker=SimpleNamespace(activity_writer=writer))
    monkeypatch.setitem(hook_calls._SERVERS, str(tmp_path), server)
    request = json.dumps({"id": 3, "call": "hook.dispatch_evidence", "args": json.loads(effect)["hook_evidence"]})
    assert json.loads(desktop_library_call.answer_line(tmp_path, request.encode())) == {"id": 3, "ok": None}
    assert submitted == [{"event": "PostToolUse"}, {"event": "PostToolUse"}]


def test_evidence_bridge_forwards_a_large_pair_to_the_writer(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import library_calls
    from codex_plugin_scanner.guard.resident_evidence_dispatch import dispatch_hook_evidence
    from codex_plugin_scanner.guard.routes import hook_calls

    part = {"fixture": "x" * (3 * 1024 * 1024)}
    fields = {"receipt": part, "payload": part, "harness": "codex"}

    def review(_store, _args):
        dispatch_hook_evidence("submit_post_tool_edge_evidence", fields, lambda **_: None)
        return {"answer": {"continue": True}}

    monkeypatch.setitem(library_calls.REGISTRY, "hook.review", review)
    framed = _line(1).replace(b"test.call", b"hook.review").replace(b'"call"', b'"accept_hook_evidence":true,"call"')
    effect, answer = desktop_library_call.answer_line(tmp_path, framed).splitlines()
    assert json.loads(answer)["ok"]["answer"] == {"continue": True}
    assert len(effect) > 4 * 1024 * 1024 + 4096

    submitted = []
    writer = SimpleNamespace(
        submit_hook_edge_evidence=lambda **_: None,
        submit_post_tool_edge_evidence=lambda **kwargs: submitted.append(kwargs),
        submit_post_tool_activity=lambda **_: None,
    )
    monkeypatch.setitem(
        hook_calls._SERVERS, str(tmp_path), SimpleNamespace(hook_worker=SimpleNamespace(activity_writer=writer))
    )
    call = (
        json.dumps(
            {
                "id": 2,
                "expires_in_ms": 30_000,
                "accept_hook_evidence": True,
                "call": "hook.dispatch_evidence",
                "args": json.loads(effect)["hook_evidence"],
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    lines = iter([call, b""])
    written: list[bytes] = []
    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), written.append) == 0
    assert [json.loads(line) for line in written] == [{"id": 2, "ok": None}]
    assert submitted == [fields]


def test_a_worker_exception_returns_a_structured_answer_and_the_pool_continues(monkeypatch, tmp_path: Path) -> None:
    calls = 0

    def _answer(_guard_home: Path, request: bytes) -> bytes:
        nonlocal calls
        calls += 1
        if json.loads(request)["id"] == 1:
            raise RuntimeError("fixture failure")
        return json.dumps({"id": json.loads(request)["id"], "ok": None}).encode() + b"\n"

    monkeypatch.setattr(desktop_library_call, "answer_line", _answer)
    written: list[bytes] = []
    lines = iter([_line(1), _line(2), b""])

    assert desktop_library_call.serve_lines(tmp_path, lambda: next(lines), written.append) == 0
    assert calls == 2
    responses = {json.loads(line)["id"]: json.loads(line) for line in written}
    assert responses[1] == {
        "id": 1,
        "error": {"type": "LibraryWorkerError", "message": "worker_failed", "kind": "library_worker"},
    }
    assert responses[2] == {"id": 2, "ok": None}

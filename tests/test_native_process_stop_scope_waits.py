"""Daemon shutdown cancels native waits owned by its background threads."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Queue

import pytest

from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_scope
from codex_plugin_scanner.guard.native_resident_stream import _PersistentNativeClient, _StreamFailure


@pytest.mark.parametrize(
    ("frame", "accepted"),
    [
        ('{"publication":"abc","file_id":"file"}', True),
        ('{"publication":"abc","publication":"abc","file_id":"file"}', False),
        ('{"publication":"abc","file_id":false}', False),
        ('{"publication":"abc","file_id":"file","other":1}', False),
        ('{"publication":"abc"}', False),
        ('{"publication":"abc","file_id":"' + "a" * 256 + '"}', False),
    ],
)
def test_binding_pipe_holds_only_a_complete_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, frame: str, accepted: bool
) -> None:
    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard.hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    plan = EVIDENCE_DELIVERY["publication"]["windows_pipe"]
    monkeypatch.setattr(scope, "_lease_executable", lambda *_args: Path(sys.executable))
    popen = subprocess.Popen
    children = []

    def start(argv, **options):
        assert argv[1:] == (*plan["argv"], str(tmp_path))
        child = popen(
            (sys.executable, "-I", "-c", "import sys; print(sys.argv[1], flush=True); sys.stdin.read()", frame),
            **options,
        )
        children.append(child)
        return child

    monkeypatch.setattr(scope.subprocess, "Popen", start)
    lease = scope.native_binding_lease(plan, tmp_path)
    if accepted:
        assert lease is not None
        binding, release = lease
        try:
            assert binding == {"publication": "abc", "file_id": "file"}
            assert children[0].poll() is None
        finally:
            release(None)
    else:
        assert lease is None
    assert children[0].poll() is not None
    if accepted:
        assert children[0].returncode == 0


@pytest.mark.parametrize("reply", ['{"held":true}', '{"held":1}', '{"held":true,"held":false}', "x" * 256])
def test_process_lease_keeps_only_the_acknowledged_holder(monkeypatch: pytest.MonkeyPatch, reply: str) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import codex_hook_launch_runtime
    from codex_plugin_scanner.guard import native_process_stop_scope as scope

    # Exercise the same real acknowledgement reader on every CI platform,
    # without changing global os.name or invoking a real Windows Job Object.
    monkeypatch.setattr(scope, "os", SimpleNamespace(name="nt", getpid=os.getpid))
    monkeypatch.setattr(codex_hook_launch_runtime, "native_launcher_path", lambda: sys.executable)
    popen = subprocess.Popen
    children = []
    script = (
        "import json,sys; request=json.loads(sys.stdin.readline()); "
        "assert request == dict(op='hold_job', process_id=int(sys.argv[1]), allow_breakaway=True); "
        "print(sys.argv[2], flush=True); sys.stdin.read()"
    )

    def start(argv, **options):
        assert argv[1:] == ("hook-launch", "--stdin")
        child = popen((sys.executable, "-I", "-c", script, str(os.getpid()), reply), **options)
        children.append(child)
        return child

    monkeypatch.setattr(scope.subprocess, "Popen", start)
    if reply == '{"held":true}':
        with scope.windows_process_lease(allow_breakaway=True) as process:
            assert process.poll() is None
        assert process.returncode == 0
    else:
        with pytest.raises(OSError, match="could not contain"):
            scope.windows_process_lease(allow_breakaway=True)
        assert children[0].poll() is not None


class _AckPipe:
    def __init__(self, owner: _CancelledLease, *, input_pipe: bool) -> None:
        self.owner = owner
        self.input_pipe = input_pipe
        self.closed = threading.Event()

    def __enter__(self) -> _AckPipe:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def write(self, data: bytes) -> int:
        assert self.input_pipe and not self.closed.is_set()
        self.owner.writing.set()
        try:
            self.owner.write_entered.set()
            if self.owner.block_write:
                assert self.owner.released.wait(2)
                raise OSError("cancelled synthetic write")
            return len(data)
        finally:
            self.owner.writing.clear()

    def flush(self) -> None:
        assert not self.closed.is_set()

    def readline(self, _limit: int) -> bytes:
        assert not self.input_pipe
        self.owner.read_entered.set()
        if self.owner.ack is not None:
            return self.owner.ack
        assert self.owner.released.wait(2)
        return b""

    def close(self) -> None:
        # Closing a writer under its active buffer lock can block forever.
        if self.input_pipe:
            assert not self.owner.writing.is_set()
            self.owner.exited.set()
            self.owner.released.set()
        self.closed.set()


class _CancelledLease:
    """No OS process/handle: a worker owns a synthetic blocked pipe."""

    def __init__(self, *, block_write: bool = False, kill_error: bool = False, ack: bytes | None = None) -> None:
        self.block_write = block_write
        self.kill_error = kill_error
        self.ack = ack
        self.writing = threading.Event()
        self.write_entered = threading.Event()
        self.read_entered = threading.Event()
        self.released = threading.Event()
        self.exited = threading.Event()
        self.stdin = _AckPipe(self, input_pipe=True)
        self.stdout = _AckPipe(self, input_pipe=False)
        self.kill_calls = 0
        self.wait_calls = 0

    def kill(self) -> None:
        self.kill_calls += 1
        if self.kill_error:
            raise OSError("synthetic kill failure")
        self.exited.set()
        self.released.set()

    def poll(self) -> int | None:
        return 0 if self.exited.is_set() else None

    def wait(self, *, timeout: float) -> int:
        self.wait_calls += 1
        if not self.exited.wait(timeout):
            raise subprocess.TimeoutExpired("fixture", timeout)
        return 0


@pytest.mark.parametrize(
    ("failure", "block_write", "kill_error"),
    [
        (KeyboardInterrupt("fixture interrupt"), False, False),
        (KeyboardInterrupt("fixture interrupt"), True, False),
        (SystemExit(7), False, False),
        (Empty(), False, False),
    ],
)
def test_unaccepted_lease_settles_owned_helper_and_preserves_interrupt(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException, block_write: bool, kill_error: bool
) -> None:
    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    process = _CancelledLease(block_write=block_write, kill_error=kill_error)
    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})

    def interrupted(_queue: Queue[bytes], _timeout: float) -> bytes:
        entered = process.write_entered if block_write else process.read_entered
        assert entered.wait(2)
        raise failure

    monkeypatch.setattr(scope, "get_unless_stopped", interrupted)
    args = (Path(sys.executable), ("fixture",), time.monotonic() + 3, 16, b"request\n")
    if isinstance(failure, Empty):
        assert scope._start_lease(*args) is None
    else:
        with pytest.raises(type(failure)) as raised:
            scope._start_lease(*args)
        assert raised.value is failure
    assert process.kill_calls == 1
    assert process.exited.is_set()
    assert process.stdin.closed.wait(2) and process.stdout.closed.wait(2)
    assert process.wait_calls >= 1


def test_unstarted_lease_worker_closes_both_owned_pipes(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    process = _CancelledLease()
    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})

    def cannot_start() -> None:
        raise RuntimeError("synthetic thread-start failure")

    monkeypatch.setattr(
        scope,
        "threading",
        SimpleNamespace(
            Event=threading.Event, Thread=lambda **_kwargs: SimpleNamespace(start=cannot_start, ident=None)
        ),
    )
    assert scope._start_lease(Path(sys.executable), ("fixture",), time.monotonic() + 3, 16) is None
    assert process.kill_calls == 1 and process.exited.is_set()
    assert process.stdin.closed.is_set() and process.stdout.closed.is_set()


@pytest.mark.parametrize("started", [False, True])
def test_interrupted_worker_start_never_transfers_pipe(monkeypatch: pytest.MonkeyPatch, started: bool) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    process = _CancelledLease()
    workers: list[threading.Thread] = []
    failure = KeyboardInterrupt("interrupted start")

    class InterruptedStart(threading.Thread):
        def start(self) -> None:
            workers.append(self)
            if started:
                super().start()
            raise failure

    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})
    monkeypatch.setattr(scope, "threading", SimpleNamespace(Event=threading.Event, Thread=InterruptedStart))
    with pytest.raises(KeyboardInterrupt) as raised:
        scope._start_lease(Path(sys.executable), ("fixture",), time.monotonic() + 3, 16, b"request\n")
    assert raised.value is failure
    assert process.kill_calls == 1 and process.exited.is_set()
    assert process.stdin.closed.is_set() and process.stdout.closed.is_set()
    if started:
        workers[0].join(timeout=2)
        assert not workers[0].is_alive()
    assert not process.read_entered.is_set() and not process.write_entered.is_set()


def test_failed_kill_does_not_wait_on_buffered_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    process = _CancelledLease(kill_error=True)
    failure = KeyboardInterrupt("synthetic kill failure")
    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})

    def interrupted(_queue: Queue[bytes], _timeout: float) -> bytes:
        assert process.read_entered.wait(2)
        raise failure

    monkeypatch.setattr(scope, "get_unless_stopped", interrupted)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            scope._start_lease(Path(sys.executable), ("fixture",), time.monotonic() + 3, 16)
        assert raised.value is failure and process.kill_calls == 1
        assert not process.stdin.closed.is_set() and not process.stdout.closed.is_set()
    finally:
        # Settle only the synthetic blocked reader. OS kill refusal cannot mean
        # that the real worker or its buffered pipe has already settled.
        process.released.set()
    assert process.stdin.closed.wait(2) and process.stdout.closed.wait(2)


def test_interrupt_at_ack_handoff_closes_completed_input(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    ack = b'{"held":true}\n'
    process = _CancelledLease(ack=ack)
    failure = KeyboardInterrupt("interrupted handoff")
    worker_finished = threading.Event()
    events = 0

    class InterruptedSettlement(threading.Event):
        def set(self) -> None:
            first = not self.is_set()
            super().set()
            if first:
                assert worker_finished.wait(2)
                raise failure

    def event() -> threading.Event:
        nonlocal events
        events += 1
        return InterruptedSettlement() if events == 3 else threading.Event()

    class ObservedThread(threading.Thread):
        def run(self) -> None:
            try:
                super().run()
            finally:
                worker_finished.set()

    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})
    monkeypatch.setattr(scope, "threading", SimpleNamespace(Event=event, Thread=ObservedThread))
    with pytest.raises(KeyboardInterrupt) as raised:
        scope._start_lease(Path(sys.executable), ("fixture",), time.monotonic() + 3, len(ack))
    assert raised.value is failure and process.kill_calls == 1
    assert worker_finished.is_set() and process.exited.is_set()
    assert process.stdin.closed.is_set() and process.stdout.closed.is_set()


def test_acknowledged_lease_transfers_live_input_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard import native_runtime

    ack = b'{"held":true}\n'
    process = _CancelledLease(ack=ack)
    monkeypatch.setattr(scope.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(native_runtime, "_isolated_environment_with", lambda _keys: {})
    result = scope._start_lease(Path(sys.executable), ("fixture",), time.monotonic() + 3, len(ack))
    assert result is not None and result == (process, ack)
    assert process.stdout.closed.is_set() and not process.stdin.closed.is_set()
    assert process.kill_calls == 0 and process.poll() is None
    scope._close_pipe(result[0], None)
    assert process.stdin.closed.is_set() and process.exited.is_set()
    assert process.kill_calls == 0


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX interrupt delivery")
def test_interrupt_reaps_waiting_lease(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.native_process_stop_scope import _start_lease

    marker = tmp_path / "started"
    script = (
        "import os, signal, sys, time; from pathlib import Path; "
        "Path(sys.argv[1]).write_text(str(os.getpid())); "
        "os.kill(int(sys.argv[2]), signal.SIGINT); time.sleep(10)"
    )
    args = ("-I", "-c", script, str(marker), str(os.getpid()))
    with pytest.raises(KeyboardInterrupt):
        _start_lease(Path(sys.executable), args, time.monotonic() + 5, 64)
    with pytest.raises(ProcessLookupError):
        os.kill(int(marker.read_text()), 0)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX lock identity")
def test_native_review_pipe_checks_identity_at_release(
    tmp_path: Path, native_hook_force: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import native_process_stop_scope as scope
    from codex_plugin_scanner.guard.native_policy_fence_window import _TRANSPORT

    monkeypatch.setattr(scope, "_lease_executable", lambda *_args: native_hook_force)
    plan = _TRANSPORT["lease"]
    (tmp_path / "extension-control-authority.gate").touch(mode=0o600)
    lock = tmp_path / "extension-control-authority.lock"
    lock.touch(mode=0o600)
    with scope.native_stdio_lease(plan, {"guard_home": str(tmp_path)}, deadline=time.monotonic() + 5) as held:
        assert held is True
    with (
        pytest.raises(TimeoutError, match="native_review_lease_lost"),
        scope.native_stdio_lease(plan, {"guard_home": str(tmp_path)}, deadline=time.monotonic() + 5) as held,
    ):
        assert held is True
        lock.rename(tmp_path / "old.lock")
        lock.touch(mode=0o600)


def test_resident_response_wait_ends_once_the_scoped_stop_event_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _PersistentNativeClient(executable=Path(sys.executable), state_dir=tmp_path, environment={})
    # A resident that reads requests and never answers.
    process = subprocess.Popen(
        (sys.executable, "-c", "import sys; sys.stdin.buffer.read()"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    responses: Queue[bytes | _StreamFailure] = Queue(maxsize=1)
    closes: list[float | None] = []
    monkeypatch.setattr(client, "_request_snapshot", lambda **_kwargs: (process, process.stdin, responses))
    monkeypatch.setattr(client, "_request_is_current", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(client, "close", lambda *, deadline_monotonic=None: closes.append(deadline_monotonic) or True)
    stop = threading.Event()
    outcome: dict[str, object] = {}

    def run() -> None:
        with native_process_stop_scope(stop):
            started = time.monotonic()
            outcome["response"] = client.request(b"{}", deadline_monotonic=started + 10.0)
            outcome["elapsed"] = time.monotonic() - started

    try:
        worker = threading.Thread(target=run)
        worker.start()
        time.sleep(0.3)
        stop.set()
        worker.join(timeout=15)
        assert not worker.is_alive()
        assert outcome["response"] is None
        elapsed = outcome["elapsed"]
        assert isinstance(elapsed, float)
        assert elapsed < 3.0
        assert len(closes) == 1
    finally:
        process.kill()
        _ = process.wait(timeout=10)
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()

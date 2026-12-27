"""Daemon shutdown cancels native waits owned by its background threads."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Queue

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

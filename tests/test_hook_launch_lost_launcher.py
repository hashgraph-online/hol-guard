"""A launcher that stops answering never leaves its client refusing launches for good."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import TypedDict

import pytest

from codex_plugin_scanner.guard import codex_hook_launch_runtime as launch
from codex_plugin_scanner.guard import hook_launcher_transport as transport
from codex_plugin_scanner.guard.hook_launcher_transport import ANNOUNCE_VARIABLE, LaunchTrace

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-in launcher is a POSIX script")

_STARTING = '{"launch":"starting"}'
_NATIVE = os.environ.get("HOL_GUARD_NATIVE_BINARY")


@pytest.fixture(autouse=True)
def _fresh_latch(monkeypatch: pytest.MonkeyPatch):
    launch._HOOK_PROCESS_SURVIVORS.clear()
    launch._LOST_LAUNCHES.clear()
    # The shared fixtures serve every launch from the compiled runtime; these tests name their own.
    monkeypatch.setattr(launch, "native_launcher_path", lambda launcher=None, **_: launcher and os.fspath(launcher))
    monkeypatch.setattr(launch, "ANSWER_GRACE_SECONDS", 0.2)
    monkeypatch.setattr(transport, "ANSWER_GRACE_SECONDS", 0.2)
    yield
    launch._HOOK_PROCESS_SURVIVORS.clear()
    launch._LOST_LAUNCHES.clear()


def _stuck_launcher(path: Path, *lines: str) -> str:
    """A launcher that writes ``lines`` and never answers a launch."""
    printed = "\n".join(f"echo '{line}'" for line in lines)
    path.write_text(f"#!/bin/sh\n{printed}\nexec sleep 60\n", encoding="utf-8")
    path.chmod(0o700)
    return str(path)


def _launch(launcher: str) -> launch.BoundedHookProcessResult:
    return launch.run_isolated_hook_process(
        ["true"],
        input_text="",
        cwd=Path.cwd(),
        environment={"PATH": os.environ["PATH"]},
        timeout_seconds=0.6,
        launcher=launcher,
    )


def _group() -> subprocess.Popen[bytes]:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)


@pytest.mark.parametrize("announces", [True, False])
def test_silence_means_nothing_started_only_from_a_launcher_that_announces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, announces: bool
) -> None:
    launcher = _stuck_launcher(tmp_path / "launcher")
    result = _launch(launcher)
    assert (result.timed_out, result.containment_failed) == (True, True)
    answer: dict[str, object] = {"stopped": [], **({"announces": True} if announces else {})}
    monkeypatch.setattr(launch, "native_launcher_call", lambda *_a, **_k: answer)
    # Another file's answer says nothing about this one.
    other = _stuck_launcher(tmp_path / "other")
    assert launch._containment_failed(launcher=other)
    assert launch._containment_failed(launcher=launcher) is not announces


def test_the_child_never_sees_the_launch_line_request(tmp_path: Path) -> None:
    """An earlier runtime refuses an unknown request field, so the request must not carry one."""
    seen = tmp_path / "seen"
    launcher = tmp_path / "launcher"
    launcher.write_text(
        f"#!/bin/sh\nread -r request\nprintf '%s\\n%s' \"${ANNOUNCE_VARIABLE}\" \"$request\" > '{seen}'\n",
        encoding="utf-8",
    )
    launcher.chmod(0o700)
    _launch(str(launcher))
    asked, request = seen.read_text(encoding="utf-8").split("\n", 1)
    assert asked == "1"
    assert "announce" not in request.lower()


class _JobOptions(TypedDict, total=False):
    allow_windows_breakaway: bool
    windows_kill_on_job_close: bool


@pytest.mark.parametrize(
    ("options", "ends_with_launcher"),
    [({}, True), ({"allow_windows_breakaway": True}, False), ({"windows_kill_on_job_close": False}, False)],
)
def test_only_a_child_held_in_its_job_ends_with_a_windows_launcher(
    monkeypatch: pytest.MonkeyPatch, options: _JobOptions, ends_with_launcher: bool
) -> None:
    traces: list[LaunchTrace] = []

    def exchange(*_args: object, trace: LaunchTrace, **_kwargs: object) -> tuple[None, bool]:
        traces.append(trace)
        return None, False

    monkeypatch.setattr(launch, "_exchange", exchange)
    cwd = Path.cwd()
    with monkeypatch.context() as patched:
        patched.setattr(launch.os, "name", "nt")
        launch.run_isolated_hook_process(
            ["true"], input_text="", cwd=cwd, environment={}, timeout_seconds=1.0, launcher="runtime", **options
        )
    assert [trace.windows_job for trace in traces] == [ends_with_launcher]


def test_an_answer_that_is_not_a_launch_line_is_left_unparsed(monkeypatch: pytest.MonkeyPatch) -> None:
    trace = LaunchTrace()

    def refuse(_line: bytes) -> object:
        raise AssertionError("a partial or large line was parsed")

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_launcher_transport.json.loads", refuse)
    assert not trace.take_line(b'{"returncode": 0')
    assert not trace.take_line(b"x" * 600 + b"\n")


def test_a_lost_child_is_stopped_by_the_next_launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    child = _group()
    try:
        started = f'{{"launch":"started","pid":{child.pid},"marker":"began"}}'
        lost = _launch(_stuck_launcher(tmp_path / "launcher", _STARTING, started))
        assert lost.containment_failed
        process = launch._LOST_LAUNCHES[0].process
        assert process is not None
        launcher_pid = process.pid
        asked: list[dict[str, object]] = []

        def settle(operation: dict[str, object], **_kwargs: object) -> dict[str, object]:
            asked.append(operation)
            return {"stopped": [], "stopped_groups": [child.pid] if len(asked) > 1 else []}

        monkeypatch.setattr(launch, "native_launcher_call", settle)
        # Still running: the next launch is refused, but the one after is not.
        assert launch._containment_failed(launcher=sys.executable)
        assert not launch._containment_failed(launcher=sys.executable)
        assert asked[0] == {
            "op": "check_survivors",
            "pids": [],
            "groups": [{"pid": child.pid, "marker": "began"}],
            "sessions": [{"id": launcher_pid, "group": child.pid}],
        }
    finally:
        child.kill()
        child.wait()


@pytest.mark.parametrize("ended", [None, "all", [1], [True]])
def test_only_a_group_that_was_asked_about_is_dropped(monkeypatch: pytest.MonkeyPatch, ended: object) -> None:
    process = subprocess.Popen(["true"])
    process.wait()
    lost = LaunchTrace(process=process, output_ended=True, starting=True, child_pid=731, child_marker="began")
    assert launch._track_lost_launch(lost)
    monkeypatch.setattr(launch, "native_launcher_call", lambda *_a, **_k: {"stopped": [], "stopped_groups": ended})
    assert launch._containment_failed(launcher=sys.executable)
    assert [lost] == launch._LOST_LAUNCHES


def test_a_launcher_killed_while_starting_its_child_is_settled_by_its_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _launch(_stuck_launcher(tmp_path / "launcher", _STARTING)).containment_failed
    [lost] = launch._LOST_LAUNCHES
    assert lost.process is not None
    session = lost.process.pid
    answers: list[object] = [None, [session + 1], [True], [session]]

    def settle(operation: dict[str, object], **_kwargs: object) -> dict[str, object]:
        assert operation == {"op": "check_survivors", "pids": [], "sessions": [{"id": session, "group": None}]}
        return {"stopped": [], "stopped_groups": [], "ended_sessions": answers.pop(0)}

    monkeypatch.setattr(launch, "native_launcher_call", settle)
    # Only an answer about this very session ends the refusals.
    assert [launch._containment_failed(launcher=sys.executable) for _ in range(4)] == [True, True, True, False]


@pytest.mark.parametrize("refusal", [None, {"error": "unknown field"}])
def test_a_runtime_that_does_not_know_sessions_still_settles_a_group(
    monkeypatch: pytest.MonkeyPatch, refusal: dict[str, object] | None
) -> None:
    process = subprocess.Popen(["true"])
    process.wait()
    lost = LaunchTrace(
        process=process, leads_session=True, output_ended=True, starting=True, child_pid=731, child_marker="began"
    )
    assert launch._track_lost_launch(lost)

    def older(operation: dict[str, object], **_kwargs: object) -> dict[str, object] | None:
        return refusal if "sessions" in operation else {"stopped": [], "stopped_groups": [731]}

    monkeypatch.setattr(launch, "native_launcher_call", older)
    assert not launch._containment_failed(launcher=sys.executable)


def _recovery_query(trace: LaunchTrace) -> dict[str, object]:
    """Read the worker's first recovery request without acting on any process."""
    from codex_plugin_scanner.guard.native_hook_direct import _DRIVER
    from codex_plugin_scanner.guard.native_stdio import exchange

    from .native_runtime_fixtures import _resolve_native_hook_runtime

    queries: list[dict[str, object]] = []

    def observe(step: dict[str, object]) -> dict[str, object]:
        query = step["query"]
        assert isinstance(query, dict)
        queries.append(query)
        return {"ok": True, "answer": {"stopped": []}}

    result = exchange(
        _resolve_native_hook_runtime(),
        time.monotonic() + 5,
        _DRIVER,
        {"quarantine": {"traces": [trace.observation()], "pids": []}},
        observe,
    )
    assert isinstance(result, dict)
    return queries[0]


def test_a_session_is_looked_at_only_once_the_launcher_and_its_lines_are_done() -> None:
    process = subprocess.Popen(["sleep", "60"])
    try:
        trace = LaunchTrace(process=process, leads_session=True, starting=True)
        assert "sessions" not in _recovery_query(trace)
        process.kill()
        process.wait()
        assert "sessions" not in _recovery_query(trace)
        trace.output_ended = True
        assert _recovery_query(trace)["sessions"] == [{"id": process.pid, "group": None}]
        trace.leads_session = False
        assert "sessions" not in _recovery_query(trace)
    finally:
        process.kill()
        process.wait()


def test_an_unsettled_answer_that_names_nobody_is_settled_by_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    process = subprocess.Popen(["true"])
    process.wait()
    lost = LaunchTrace(process=process, leads_session=True, output_ended=True, starting=True)
    assert launch._track_lost_launch(lost, {"survivors": []})
    assert not launch._HOOK_PROCESS_SURVIVORS
    monkeypatch.setattr(launch, "native_launcher_call", lambda *_a, **_k: {"ended_sessions": [process.pid]})
    assert not launch._containment_failed(launcher=sys.executable)


def test_launch_lines_are_read_to_their_end_before_the_output_closes(tmp_path: Path) -> None:
    """Closing the output under its reader left a launch that nothing could settle."""
    for attempt in range(5):
        _launch(_stuck_launcher(tmp_path / f"launcher-{attempt}", _STARTING))
        [lost] = launch._LOST_LAUNCHES
        until = time.monotonic() + 5
        while not lost.output_ended and time.monotonic() < until:
            time.sleep(0.01)
        assert "sessions" in _recovery_query(lost)
        launch._LOST_LAUNCHES.clear()


def test_a_lost_launch_line_never_proves_that_nothing_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_trace: LaunchTrace, _line: bytes) -> bool:
        raise OSError("read failed")

    monkeypatch.setattr(LaunchTrace, "take_line", broken)
    assert _launch(_stuck_launcher(tmp_path / "launcher", _STARTING)).containment_failed
    [lost] = launch._LOST_LAUNCHES
    lost.announces = True
    assert not lost.child_ended()
    assert "sessions" in _recovery_query(lost)


def test_a_launcher_that_is_still_exiting_is_read_again(monkeypatch: pytest.MonkeyPatch) -> None:
    process = subprocess.Popen(["sleep", "60"])
    trace = LaunchTrace(process=process, announces=True)
    assert launch._track_lost_launch(trace)
    process.kill()
    process.wait()
    # Its exit alone is not enough while its last lines are still unread.
    assert launch._containment_failed(launcher=sys.executable)
    trace.output_ended = True
    assert launch.hook_processes_contained()


def test_a_windows_launchers_exit_ends_its_job() -> None:
    process = subprocess.Popen(["true"])
    process.wait()
    started = LaunchTrace(windows_job=True, process=process, output_ended=True, starting=True, child_pid=731)
    unknown = LaunchTrace(windows_job=True, process=process, output_ended=True, starting=True)
    assert started.child_ended()
    assert "groups" not in _recovery_query(started)
    assert not unknown.child_ended()


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
def test_launcher_checks_each_marker_before_confirming_a_reused_id() -> None:
    assert _NATIVE is not None
    child = _group()
    groups = [{"pid": child.pid, "marker": marker} for marker in ("previous", None)]
    request = {"op": "check_survivors", "groups": groups, "pids": []}
    try:
        answer = launch.native_launcher_call(request, launcher=_NATIVE)
        assert answer is not None and answer["stopped_groups"] == []
        assert child.poll() is None
    finally:
        child.kill()
        child.wait()
    answer = launch.native_launcher_call(request, launcher=_NATIVE)
    assert answer is not None and answer["stopped_groups"] == [child.pid]


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
def test_reaped_group_does_not_clear_an_unreaped_launch_with_the_same_id() -> None:
    assert _NATIVE is not None
    child = _group()
    child.kill()
    child.wait()
    active = _group()
    try:
        older = LaunchTrace(process=child, starting=True, output_ended=True, child_pid=child.pid)
        newer = LaunchTrace(process=active, starting=True, output_ended=True, child_pid=child.pid)
        assert launch._track_lost_launch(older)
        assert launch._track_lost_launch(newer)
        assert launch._containment_failed(launcher=_NATIVE)
        assert [newer] == launch._LOST_LAUNCHES
    finally:
        active.kill()
        active.wait()
    assert not launch._containment_failed(launcher=_NATIVE)


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
def test_the_real_launcher_recovers_a_process_that_lost_one(tmp_path: Path) -> None:
    """The reported failure: one lost launcher made every later helper launch fail."""
    child = _group()
    assert _NATIVE is not None
    announced = launch.run_isolated_hook_process(
        ["/bin/echo", "ready"],
        input_text="",
        cwd=tmp_path,
        environment={},
        timeout_seconds=10.0,
        launcher=_NATIVE,
    )
    assert announced.stdout == "ready\n"
    started = f'{{"launch":"started","pid":{child.pid},"marker":null}}'
    assert _launch(_stuck_launcher(tmp_path / "launcher", _STARTING, started)).containment_failed
    child.kill()
    child.wait()
    until = time.monotonic() + 10
    while launch._containment_failed(launcher=_NATIVE) and time.monotonic() < until:
        time.sleep(0.05)
    again = launch.run_isolated_hook_process(
        ["/bin/echo", "again"],
        input_text="",
        cwd=tmp_path,
        environment={},
        timeout_seconds=10.0,
        launcher=_NATIVE,
    )
    assert (again.stdout, again.containment_failed) == ("again\n", False)


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
@pytest.mark.parametrize("readable", [True, False])
def test_no_child_starts_when_its_launch_line_cannot_be_written(tmp_path: Path, readable: bool) -> None:
    """A client that never saw the line takes that as proof that nothing started."""
    assert _NATIVE is not None
    ran = tmp_path / "ran"
    request = {
        "op": "launch",
        "command": ["/usr/bin/touch", str(ran)],
        "cwd": str(tmp_path),
        "environment": {},
        "input_text": "",
        "timeout_millis": 10_000,
        "output_limit": 1024,
    }
    read_end, write_end = os.pipe()
    if not readable:
        os.close(read_end)
    launcher = subprocess.Popen(
        [_NATIVE, *transport.LAUNCHER_ARGS],
        stdin=subprocess.PIPE,
        stdout=write_end,
        stderr=subprocess.DEVNULL,
        env={**os.environ, ANNOUNCE_VARIABLE: "1"},
    )
    os.close(write_end)
    assert launcher.stdin is not None
    launcher.stdin.write(json.dumps(request).encode() + b"\n")
    launcher.stdin.flush()
    launcher.wait(timeout=30)
    launcher.stdin.close()
    if readable:
        os.close(read_end)
    assert ran.exists() is readable


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
def test_the_real_launcher_stops_a_child_that_was_never_named(tmp_path: Path) -> None:
    """The launcher died after it started the child and before it could say which."""
    assert _NATIVE is not None
    named = tmp_path / "child"
    launcher = tmp_path / "launcher"
    launcher.write_text(
        f"#!/bin/sh\necho '{_STARTING}'\nsleep 60 >/dev/null 2>&1 &\necho $! > '{named}'\nexec sleep 60\n",
        encoding="utf-8",
    )
    launcher.chmod(0o700)
    assert _launch(str(launcher)).containment_failed
    child = int(named.read_text(encoding="utf-8"))
    os.kill(child, 0)
    until = time.monotonic() + 10
    while launch._containment_failed(launcher=_NATIVE) and time.monotonic() < until:
        time.sleep(0.05)
    assert launch.hook_processes_contained()
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)

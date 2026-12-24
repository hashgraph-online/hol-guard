"""A lost launcher cannot clear uncertainty without retained ownership proof."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard import codex_hook_launch_runtime as launch
from codex_plugin_scanner.guard import hook_launcher_transport as transport
from codex_plugin_scanner.guard.hook_launch_trace import ANNOUNCE_VARIABLE, LaunchTrace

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


def _finished_process() -> subprocess.Popen[bytes]:
    """Only the poll result matters to the trace; no real process is launched."""
    return cast("subprocess.Popen[bytes]", SimpleNamespace(poll=lambda: 0))


def test_silence_and_later_capability_do_not_prove_nothing_started(monkeypatch: pytest.MonkeyPatch) -> None:
    lost = LaunchTrace(process=_finished_process(), output_ended=True)
    assert launch._track_lost_launch(lost)

    def refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("a lost launcher must not be checked by path or group")

    monkeypatch.setattr(launch, "native_launcher_call", refuse)
    assert launch._containment_failed(launcher="runtime")
    assert [lost] == launch._LOST_LAUNCHES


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


@pytest.mark.parametrize(
    ("options", "ends_with_launcher"),
    [({}, True), ({"allow_windows_breakaway": True}, False), ({"windows_kill_on_job_close": False}, False)],
)
def test_only_a_child_held_in_its_job_ends_with_a_windows_launcher(
    monkeypatch: pytest.MonkeyPatch, options: dict[str, bool], ends_with_launcher: bool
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

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_launch_trace.json.loads", refuse)
    assert not trace.take_line(b'{"returncode": 0')
    assert not trace.take_line(b"x" * 600 + b"\n")


def test_posix_lost_group_is_never_sent_to_a_later_launcher(monkeypatch: pytest.MonkeyPatch) -> None:
    lost = LaunchTrace(process=_finished_process(), output_ended=True, starting=True, child_pid=731)
    assert launch._track_lost_launch(lost)
    asked: list[dict[str, object]] = []

    def settle(operation: dict[str, object], **_kwargs: object) -> dict[str, object]:
        asked.append(operation)
        return {"stopped": [144], "stopped_groups": [731], "announces": True}

    monkeypatch.setattr(launch, "native_launcher_call", settle)
    # A prior-runtime answer can clear the existing historical PID-only latch,
    # but cannot attest the unresolved group or the executable that launched it.
    launch._HOOK_PROCESS_SURVIVORS.add(144)
    assert launch._containment_failed(launcher="runtime")
    assert not launch._HOOK_PROCESS_SURVIVORS
    assert [lost] == launch._LOST_LAUNCHES
    assert asked == [{"op": "check_survivors", "pids": [144]}]
    assert launch._containment_failed(launcher="runtime")
    assert len(asked) == 1


@pytest.mark.parametrize("ended", [None, "all", [1], [True], [731]])
def test_no_later_answer_clears_a_lost_group(monkeypatch: pytest.MonkeyPatch, ended: object) -> None:
    lost = LaunchTrace(process=_finished_process(), output_ended=True, starting=True, child_pid=731)
    assert launch._track_lost_launch(lost)
    launch._HOOK_PROCESS_SURVIVORS.add(144)
    monkeypatch.setattr(
        launch, "native_launcher_call", lambda *_a, **_k: {"stopped": [144], "stopped_groups": ended}
    )
    assert launch._containment_failed(launcher="runtime")
    assert [lost] == launch._LOST_LAUNCHES


def test_a_launcher_killed_while_starting_its_child_stays_latched(tmp_path: Path) -> None:
    assert _launch(_stuck_launcher(tmp_path / "launcher", _STARTING)).containment_failed
    assert not launch.hook_processes_contained()


def test_a_windows_job_is_not_settled_until_the_launchers_output_ends() -> None:
    process = _finished_process()
    trace = LaunchTrace(windows_job=True, process=process, starting=True, child_pid=731)
    assert launch._track_lost_launch(trace)
    assert launch._containment_failed(launcher="runtime")
    trace.output_ended = True
    assert launch.hook_processes_contained()


def test_a_windows_launchers_exit_ends_its_job() -> None:
    process = _finished_process()
    started = LaunchTrace(windows_job=True, process=process, output_ended=True, starting=True, child_pid=731)
    unknown = LaunchTrace(windows_job=True, process=process, output_ended=True, starting=True)
    assert started.child_ended()
    assert not unknown.child_ended()


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
def test_the_real_launcher_full_answer_does_not_latch(tmp_path: Path) -> None:
    assert _NATIVE is not None
    for word in ("ready", "again"):
        answered = launch.run_isolated_hook_process(
            ["/bin/echo", word],
            input_text="",
            cwd=tmp_path,
            environment={},
            timeout_seconds=10.0,
            launcher=_NATIVE,
        )
        assert (answered.stdout, answered.containment_failed) == (f"{word}\n", False)


@pytest.mark.skipif(not _NATIVE, reason="needs the compiled runtime")
@pytest.mark.parametrize("readable", [True, False])
def test_no_child_starts_when_its_launch_line_cannot_be_written(tmp_path: Path, readable: bool) -> None:
    """The launcher must refuse before spawning if it cannot announce first."""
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

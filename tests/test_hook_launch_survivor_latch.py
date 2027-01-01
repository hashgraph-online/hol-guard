"""An unsettled hook survivor stays tracked until its process is confirmed gone."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_hook_launch_runtime as launch
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.hook_launcher_transport import exchange_launch
from codex_plugin_scanner.guard.native_runtime_request_scope import native_status_request_scope

_ANSWER = {
    "returncode": 0,
    "stdout": "",
    "stderr": "",
    "output_limit_exceeded": False,
    "timed_out": False,
    "containment_failed": False,
    "capture_incomplete": False,
    "quarantine_settled": True,
    "survivors": [],
}


@pytest.fixture(autouse=True)
def _clean_latch():
    launch._HOOK_PROCESS_SURVIVORS.clear()
    launch._LOST_LAUNCHES.clear()
    # A held latch reuses a runtime that was already found and never looks for
    # one, and an earlier test in the same worker may have cleared that result.
    # The scope keeps it even when the runtime was built moments ago.
    with native_status_request_scope():
        native_runtime.native_runtime_status()
        yield
    launch._HOOK_PROCESS_SURVIVORS.clear()
    launch._LOST_LAUNCHES.clear()


def _run(monkeypatch: pytest.MonkeyPatch, answer: Mapping[str, object]) -> launch.BoundedHookProcessResult:
    def exchange(*args: object, **kwargs: object) -> tuple[dict[str, object], bool]:
        return dict(answer), True

    monkeypatch.setattr(launch, "_exchange", exchange)
    return launch.run_isolated_hook_process(
        ["true"],
        input_text="",
        cwd=Path.cwd(),
        environment={},
        timeout_seconds=5.0,
        launcher="native-launcher",
    )


def test_an_inconsistent_launch_cannot_release_quarantine(monkeypatch: pytest.MonkeyPatch) -> None:
    unsettled = {**_ANSWER, "containment_failed": True, "quarantine_settled": False, "survivors": [731]}
    for answer in (
        {**unsettled, "quarantine_action": "settled"},
        {**unsettled, "survivors": [731, False]},
        {**unsettled, "survivors": [731, 2**32]},
        {**unsettled, "containment_failed": False},
        {**unsettled, "quarantine_settled": True},
        {**_ANSWER, "quarantine_settled": 1},
    ):
        launch._HOOK_PROCESS_SURVIVORS.clear()
        assert _run(monkeypatch, answer).containment_failed
        assert set(launch._HOOK_PROCESS_SURVIVORS) == {launch._UNKNOWN_SURVIVOR}


def test_quarantine_retry_can_settle_without_erasing_the_launch_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    for extra in ({}, {"quarantine_action": "settled"}):
        assert _run(monkeypatch, {**_ANSWER, **extra, "containment_failed": True}).containment_failed
        assert launch.hook_processes_contained()


def test_a_later_contained_launch_does_not_clear_an_unsettled_survivor(monkeypatch: pytest.MonkeyPatch) -> None:
    holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        unsettled = {
            **_ANSWER,
            "containment_failed": True,
            "quarantine_settled": False,
            "survivors": [holder.pid],
        }
        unsettled_result = _run(monkeypatch, unsettled)
        assert (unsettled_result.containment_failed, unsettled_result.never_started) == (True, False)
        assert launch.hook_processes_contained() is False
        # A launch that contained its own child says nothing about the survivor.
        refused = _run(monkeypatch, dict(_ANSWER))
        assert (refused.containment_failed, refused.never_started) == (True, True)
        assert launch.hook_processes_contained() is False
    finally:
        holder.kill()
        holder.wait()


@pytest.mark.skipif(os.name == "nt", reason="the stop probe is POSIX only")
def test_the_latch_clears_once_the_survivor_is_confirmed_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = os.getpid()
    unsettled = {**_ANSWER, "containment_failed": True, "quarantine_settled": False, "survivors": [pid]}
    _run(monkeypatch, unsettled)
    replies = iter([None, {"stopped": [pid, pid + 1]}, {"stopped": [pid]}])

    def check(operation: dict[str, object], **kwargs: object) -> Mapping[str, object] | None:
        assert operation == {"op": "check_survivors", "pids": [pid]}
        return next(replies)

    monkeypatch.setattr(launch, "native_launcher_path", lambda *_a, **_k: sys.executable)
    monkeypatch.setattr(launch, "native_launcher_call", check)
    assert launch.hook_processes_contained() is False
    assert launch.hook_processes_contained() is False
    assert launch.hook_processes_contained() is True
    assert _run(monkeypatch, dict(_ANSWER)).containment_failed is False


def test_a_survivor_the_launcher_cannot_name_is_never_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    unsettled = {**_ANSWER, "containment_failed": True, "quarantine_settled": False}
    _run(monkeypatch, unsettled)
    assert launch.hook_processes_contained() is False
    assert _run(monkeypatch, dict(_ANSWER)).containment_failed
    assert launch.hook_processes_contained() is False


@pytest.mark.skipif(os.name == "nt", reason="the stop probe is POSIX only")
def test_cold_launcher_resolution_can_check_the_latch(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = 731
    launch._track_survivors({"survivors": [pid]})
    calls = []

    def check(operation, *, launcher, deadline):
        assert operation == {"op": "check_survivors", "pids": [pid]}
        assert launcher == sys.executable
        calls.append(operation)
        return {"stopped": [pid]}

    def resolve(*, deadline, cached_only):
        assert cached_only
        assert not launch._HOOK_PROCESS_SURVIVORS_LOCK.locked()
        assert not launch._containment_failed(deadline=deadline, launcher=sys.executable)
        return sys.executable

    monkeypatch.setattr(launch, "native_launcher_call", check)
    monkeypatch.setattr(launch, "native_launcher_path", resolve)
    assert launch.hook_processes_contained()
    assert len(calls) == 1


@pytest.mark.skipif(os.name == "nt", reason="the stop probe is POSIX only")
def test_resolution_rechecks_the_live_latch(monkeypatch: pytest.MonkeyPatch) -> None:
    launch._track_survivors({"survivors": [731]})

    def resolve(*, deadline, cached_only):
        assert cached_only
        assert not launch._HOOK_PROCESS_SURVIVORS_LOCK.locked()
        launch._track_survivors(None)
        return sys.executable

    def unexpected(*args, **kwargs):
        raise AssertionError("must not clear an unknown survivor")

    monkeypatch.setattr(launch, "native_launcher_call", unexpected)
    monkeypatch.setattr(launch, "native_launcher_path", resolve)
    assert not launch.hook_processes_contained()
    assert set(launch._HOOK_PROCESS_SURVIVORS) == {launch._UNKNOWN_SURVIVOR, 731}


@pytest.mark.skipif(os.name == "nt", reason="the stop probe is POSIX only")
def test_survivor_check_on_cold_cache_does_not_probe_capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    launch._track_survivors({"survivors": [731]})
    monkeypatch.setattr(native_runtime, "native_mode", lambda: "auto")
    monkeypatch.setattr(native_runtime, "_runtime_candidates", tuple)
    monkeypatch.setattr(native_runtime, "scoped_status", lambda _: None)
    monkeypatch.setattr(native_runtime, "process_status", lambda *_: None)

    def unexpected(*args, **kwargs):
        raise AssertionError("a shutdown check cannot wait for an uncached capability probe")

    monkeypatch.setattr(native_runtime, "_compute_runtime_status", unexpected)
    assert not launch.hook_processes_contained(deadline_monotonic=time.monotonic() + 0.1)
    assert {731} == launch._HOOK_PROCESS_SURVIVORS


@pytest.mark.skipif(os.name == "nt", reason="the stop probe is POSIX only")
def test_resolution_miss_rechecks_a_latch_cleared_by_a_concurrent_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    launch._track_survivors({"survivors": [731]})

    def resolve(*, deadline, cached_only):
        assert cached_only
        monkeypatch.setattr(launch, "native_launcher_call", lambda *args, **kwargs: {"stopped": [731]})
        assert not launch._containment_failed(deadline=deadline, launcher=sys.executable)
        return None

    monkeypatch.setattr(launch, "native_launcher_path", resolve)
    assert launch.hook_processes_contained()


@pytest.mark.parametrize("bounded_input", [False, True])
def test_cancelled_partial_frame_cannot_commit(
    monkeypatch: pytest.MonkeyPatch, bounded_input: bool, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import hook_launcher_transport as transport

    stop = threading.Event()
    received = tmp_path / "committed"
    spawn = subprocess.Popen

    def reader(_argv, **kwargs):
        code = "import sys,json,pathlib; json.loads(sys.stdin.readline()); pathlib.Path('committed').touch()"
        return spawn([sys.executable, "-I", "-c", code], **kwargs)

    write = transport.write_to_pipe
    frames = []

    def cancel_before_commit(writer, data, **kwargs):
        frames.append(data)
        if data == b"}":
            stop.set()
        return write(writer, data, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", reader)
    monkeypatch.setattr(transport, "write_to_pipe", cancel_before_commit)
    assert exchange_launch(
        sys.executable,
        {"op": "launch"},
        cwd=tmp_path,
        environment=dict(os.environ),
        deadline=time.monotonic() + 5,
        stop_event=stop,
        popen_options=launch.launcher_popen_options,
        on_interruption=lambda _reply: pytest.fail("incomplete request"),
        bounded_input=bounded_input,
    ) == (None, False)
    assert frames[-1] == b"}"
    assert not received.exists()


@pytest.mark.parametrize("bounded_input", [False, True])
def test_launcher_transport_does_not_spawn_after_cancellation(monkeypatch: pytest.MonkeyPatch, bounded_input: bool):
    stop = threading.Event()
    stop.set()

    def unexpected(*args, **kwargs):
        raise AssertionError("the launcher must not spawn after cancellation")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    assert exchange_launch(
        sys.executable,
        {},
        cwd=Path.cwd(),
        environment={},
        deadline=time.monotonic() + 5,
        stop_event=stop,
        popen_options=launch.launcher_popen_options,
        on_interruption=unexpected,
        bounded_input=bounded_input,
    ) == (None, False)

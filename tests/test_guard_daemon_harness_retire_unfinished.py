"""A clean-up asks a slow test daemon once more, and still fails when something keeps running."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet.cleanup import cleanup_case_resources
from ci.guard_daemon_harness import GuardDaemonServer
from ci.native_runtime import probe_installed_pi_output as probe
from codex_plugin_scanner.guard.routes import hook_calls


class _Worker:
    """A hook worker whose evidence drain has ended by the time of the given answers."""

    def __init__(self, answers: Iterator[bool]) -> None:
        self._answers = answers
        self._direct_evidence_drain: object | None = object()
        self.asked = 0

    def close(self, *, deadline_monotonic: float) -> bool:
        assert deadline_monotonic > 0
        self.asked += 1
        ended = next(self._answers)
        if ended:
            self._direct_evidence_drain = None
        return ended


def _always(answer: bool) -> Iterator[bool]:
    while True:
        yield answer


def _daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, worker: _Worker) -> GuardDaemonServer:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    host = SimpleNamespace(hook_worker=worker, server_close=lambda *, timeout_seconds: True)
    monkeypatch.setattr(hook_calls, "_SERVERS", {str(guard_home): host})
    daemon = object.__new__(GuardDaemonServer)
    daemon.store = SimpleNamespace(guard_home=guard_home)
    daemon._daemon = SimpleNamespace(_process=None, stop=lambda: None)
    daemon._library = SimpleNamespace(close=lambda *, deadline_monotonic: True)
    return daemon


def test_a_drain_that_ends_after_its_own_limit_is_asked_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    worker = _Worker(iter((False, True)))
    daemon = _daemon(tmp_path, monkeypatch, worker)
    probe._cleanup_installed_daemon(daemon)
    assert worker.asked == 2
    assert daemon.unfinished_stop_steps == ()


def test_a_daemon_that_stopped_is_not_asked_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    worker = _Worker(_always(True))
    probe._cleanup_installed_daemon(_daemon(tmp_path, monkeypatch, worker))
    assert worker.asked == 1


def test_a_drain_that_never_ends_fails_the_clean_up_and_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = _Worker(_always(False))
    daemon = _daemon(tmp_path, monkeypatch, worker)
    monkeypatch.setattr(probe, "_cleanup_native", lambda *_args: None)
    failed: list[dict[str, str]] = []
    result = cleanup_case_resources(daemon, None, tmp_path / "guard-home", tmp_path, failed)
    assert result["cleanup_ok"] is False
    assert worker.asked == 2
    assert failed == [
        {"step": "installed-daemon", "error": "ProbeCleanupUnsafeError", "still_running": "evidence-drain"}
    ]


def test_a_stop_that_timed_out_is_not_started_twice(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def bounded_call(_daemon: object, method_name: str) -> object:
        calls.append(method_name)
        if method_name == "stop":
            raise probe._DaemonCallTimeoutError("synthetic timeout")
        return False

    monkeypatch.setattr(probe, "_bounded_daemon_call", bounded_call)
    with pytest.raises(probe.ProbeCleanupUnsafeError):
        probe._cleanup_installed_daemon(SimpleNamespace(retire_unfinished=lambda: None))
    assert calls == ["stop", "_finish_service"]

"""Stopping the test daemon releases the pack cache, as ending the library process does."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci import guard_daemon_harness
from codex_plugin_scanner.guard import extension_control_host


def _daemon(guard_home: Path) -> guard_daemon_harness.GuardDaemonServer:
    daemon = object.__new__(guard_daemon_harness.GuardDaemonServer)
    daemon.store = SimpleNamespace(guard_home=guard_home)
    daemon._daemon = SimpleNamespace(stop=lambda: None, _process=None)
    daemon._library = SimpleNamespace(close=lambda deadline_monotonic: True)
    return daemon


def _host(name: str, closed: list[str]) -> SimpleNamespace:
    """A service that prepared one pack, with the locks its requests hold."""

    lease = SimpleNamespace(close=lambda: closed.append(name))
    candidate = SimpleNamespace(draft=SimpleNamespace(_cache_lease=lease))
    api = SimpleNamespace(
        _preview_lock=threading.Lock(),
        _apply_lock=threading.Lock(),
        _proof_lock=threading.Lock(),
        _candidates=SimpleNamespace(values={name: candidate}, closed=False),
        _pending_proofs={},
    )
    return SimpleNamespace(api=api)


def test_a_stopped_daemon_lets_go_of_the_packs_a_preview_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[str] = []
    stopped, other = tmp_path / "stopped", tmp_path / "other"
    hosts = {stopped: _host("stopped", closed), other: _host("other", closed)}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)
    daemon = _daemon(stopped)

    daemon.stop()

    assert closed == ["stopped"]
    assert list(hosts) == [other]
    assert daemon._finish_service() is True


def test_a_daemon_that_could_not_release_its_packs_is_not_stopped_until_a_later_stop_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[str] = []
    host = _host("busy", closed)
    hosts = {tmp_path: host}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)
    monkeypatch.setattr(guard_daemon_harness, "_HOST_RETIRE_SECONDS", 0.05)
    daemon = _daemon(tmp_path)

    with host.api._preview_lock:
        started = time.monotonic()
        daemon.stop()
        waited = time.monotonic() - started

    assert waited < 2.0
    assert daemon._finish_service() is False
    assert hosts == {tmp_path: host}
    assert closed == []

    daemon.stop()

    assert daemon._finish_service() is True
    assert hosts == {}
    assert closed == ["busy"]


def test_a_stop_does_not_wait_out_another_homes_starting_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[str] = []
    hosts = {tmp_path: _host("idle", closed)}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)
    monkeypatch.setattr(guard_daemon_harness, "_HOST_RETIRE_SECONDS", 0.05)
    daemon = _daemon(tmp_path)

    with extension_control_host._HOSTS_LOCK:
        started = time.monotonic()
        daemon.stop()
        waited = time.monotonic() - started

    assert waited < 2.0
    assert daemon._finish_service() is False
    assert list(hosts) == [tmp_path]

    daemon.stop()

    assert daemon._finish_service() is True
    assert closed == ["idle"]

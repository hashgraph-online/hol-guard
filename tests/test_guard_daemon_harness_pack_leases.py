"""Stopping the test daemon releases the pack cache, as ending the library process does."""

from __future__ import annotations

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


def test_a_stopped_daemon_lets_go_of_the_packs_a_preview_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    released: list[str] = []

    def kept(name: str) -> SimpleNamespace:
        def release() -> bool:
            released.append(name)
            return True

        return SimpleNamespace(api=SimpleNamespace(release_prepared_cache_leases=release))

    stopped, other = tmp_path / "stopped", tmp_path / "other"
    hosts = {stopped: kept("stopped"), other: kept("other")}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)
    daemon = _daemon(stopped)

    daemon.stop()

    assert released == ["stopped"]
    assert list(hosts) == [other]
    assert daemon._finish_service() is True


def test_a_daemon_that_could_not_release_its_packs_is_not_stopped_until_a_later_stop_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = [False, True]
    host = SimpleNamespace(api=SimpleNamespace(release_prepared_cache_leases=lambda: answers.pop(0)))
    hosts = {tmp_path: host}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)
    daemon = _daemon(tmp_path)

    daemon.stop()

    assert daemon._finish_service() is False
    assert hosts == {tmp_path: host}

    daemon.stop()

    assert daemon._finish_service() is True
    assert hosts == {}

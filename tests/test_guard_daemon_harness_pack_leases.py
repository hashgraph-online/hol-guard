"""Stopping the test daemon releases the pack cache, as ending the library process does."""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci import guard_daemon_harness
from codex_plugin_scanner.guard import extension_control_host


def test_a_stopped_daemon_lets_go_of_the_packs_a_preview_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    released: list[str] = []

    def kept(name: str) -> SimpleNamespace:
        return SimpleNamespace(api=SimpleNamespace(release_prepared_cache_leases=lambda: released.append(name)))

    stopped, other = tmp_path / "stopped", tmp_path / "other"
    hosts = {stopped: kept("stopped"), other: kept("other")}
    monkeypatch.setattr(extension_control_host, "_HOSTS", hosts)

    assert guard_daemon_harness._retire_resident_hosts(stopped, [], time.monotonic() + 1.0) == []

    assert released == ["stopped"]
    assert list(hosts) == [other]

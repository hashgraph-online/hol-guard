"""A daemon child that can no longer start helpers makes way for a new one."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_hook_launch_runtime as launch
from codex_plugin_scanner.guard.cli import desktop_daemon_workers as children


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch, "_refusing_since", None)
    monkeypatch.setattr(launch, "_replaced_by_daemon", False)


def _refuse(at: float, ended: list[int]) -> None:
    launch.note_refused(now=lambda: at, end=ended.append)


def test_a_child_that_keeps_refusing_ends_itself() -> None:
    launch.bind_launcher_supervisor("daemon-workers")
    ended: list[int] = []
    _refuse(100.0, ended)
    _refuse(100.0 + 90.0 - 1, ended)
    assert ended == []
    _refuse(100.0 + 90.0, ended)
    assert ended == [75]


def test_an_allowed_launch_starts_the_wait_again() -> None:
    launch.bind_launcher_supervisor("daemon-workers")
    ended: list[int] = []
    _refuse(100.0, ended)
    launch.note_allowed()
    _refuse(100.0 + 90.0, ended)
    assert ended == []


def test_a_process_nobody_replaces_only_refuses() -> None:
    ended: list[int] = []
    _refuse(100.0, ended)
    _refuse(100_000.0, ended)
    assert ended == []


def test_the_reason_is_in_the_log_before_the_process_ends(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.runtime_health import background_diagnostics as background
    from codex_plugin_scanner.guard.runtime_health.diagnostics import BackgroundLogWriter, DaemonDiagnostics

    launch.bind_launcher_supervisor("daemon-workers")
    writer = BackgroundLogWriter(tmp_path)
    background.install_sink(writer.error, notice=writer.notice, finish=writer.close)
    logged: list[str] = []
    try:
        launch.note_refused(now=lambda: 100.0)
        launch.note_refused(
            now=lambda: 100.0 + 90.0,
            end=lambda _code: logged.append(DaemonDiagnostics(tmp_path).log_path.read_text(encoding="utf-8")),
        )
    finally:
        background.release_sink(writer.error)
        writer.close()
    assert "helper_launches_stuck" in logged[0]


def test_every_refused_launch_is_counted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[str] = []
    monkeypatch.setattr(launch, "note_refused", lambda: seen.append("refused"))
    monkeypatch.setattr(launch, "note_allowed", lambda: seen.append("allowed"))
    monkeypatch.setattr(launch, "native_launcher_path", lambda launcher=None, **_: "runtime")
    monkeypatch.setattr(launch, "_exchange", lambda *_a, **_k: (None, False))
    for latched in (True, False):
        monkeypatch.setattr(launch, "_containment_failed", lambda latched=latched, **_: latched)
        result = launch.run_isolated_hook_process(
            ["true"], input_text="", cwd=tmp_path, environment={}, timeout_seconds=1.0
        )
        assert result.never_started is latched
    assert seen == ["refused", "allowed"]


@pytest.mark.parametrize(
    ("command", "replaced"), [("daemon-workers", True), ("library-serve", True), ("library-call", False)]
)
def test_only_the_children_the_daemon_replaces_end_themselves(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, replaced: bool
) -> None:
    for name in ("_start_runtime_status", "_start_bundle_check"):
        monkeypatch.setattr(children, name, lambda *_a: None)
    monkeypatch.setattr(children, "_start_legacy_library_relay", lambda *_a: None)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_context.bind_context_digest_home", lambda _home: None)
    monkeypatch.setattr(children, "_child", lambda _command: lambda _home: 0)
    assert children.run_daemon_workers_cli(["desktop", command, "--guard-home", str(tmp_path)]) == 0
    assert launch._replaced_by_daemon is replaced

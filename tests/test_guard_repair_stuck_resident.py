"""``hol-guard repair`` restarts a resident whose review workers are stuck.

A resident whose evaluation workers are all blocked still answers its health
check, so the daemon step used to report it healthy and leave every hook
running out of time. The step now asks the native runtime to stop such a
resident and reports the daemon as restarted.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_runtime, repair_engine
from codex_plugin_scanner.guard.runtime_health import runtime_repair


def _guard_home(tmp_path: Path) -> Path:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    (guard_home / "daemon-state.json").write_text("{}", encoding="utf-8")
    return guard_home


def _runtime(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: dict[str, object] | None) -> list[tuple]:
    calls: list[tuple] = []
    status = SimpleNamespace(
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        available=True,
        compatible=True,
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)

    def run(path: Path, args: tuple[str, ...], **options: object) -> str | None:
        calls.append(args)
        # On Windows a replacement started by a repair must outlive the command.
        assert options["windows_kill_on_job_close"] is ("--dry-run" in args)
        return None if answer is None else json.dumps(answer)

    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    monkeypatch.setattr(
        runtime_repair,
        "repair_guard_daemon_runtime",
        lambda guard_home, home_dir: {"runtime_status": "current"},
    )
    return calls


@pytest.mark.parametrize("state", ["stuck", "unresponsive"])
def test_a_stuck_resident_is_stopped_and_reported_restarted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, state: str
) -> None:
    guard_home = _guard_home(tmp_path)
    calls = _runtime(monkeypatch, tmp_path, {"state": state, "stuck_workers": 15, "workers": 15, "stopped": True})

    result = repair_engine._daemon_result(guard_home, home_dir=tmp_path, dry_run=False)

    assert result == {"step": "daemon", "runtime_status": "restarted"}
    assert calls == [("resident-recover", "--state-dir", str(guard_home / "native-runtime"))]


def test_a_resident_nothing_replaced_fails_the_daemon_step(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    guard_home = _guard_home(tmp_path)
    answer = {"state": "unresponsive", "stopped": True, "start_error": "native_resident_start_timeout"}
    _runtime(monkeypatch, tmp_path, answer)

    result = repair_engine._daemon_result(guard_home, home_dir=tmp_path, dry_run=False)

    assert result["error_type"] == "StuckResidentNotStoppedError"
    assert "native_resident_start_timeout" in str(result["error_message"])
    assert "runtime_status" not in result


def test_a_dry_run_reports_a_stuck_resident_without_stopping_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    guard_home = _guard_home(tmp_path)
    calls = _runtime(monkeypatch, tmp_path, {"state": "stuck", "stuck_workers": 2, "workers": 15, "stopped": False})
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_daemon_peer.verified_live_guard_daemon_identity",
        lambda guard_home: {"pid": 1},
    )

    result = repair_engine._daemon_result(guard_home, home_dir=tmp_path, dry_run=True)

    assert result == {"step": "daemon", "probe": "unhealthy"}
    assert calls == [("resident-recover", "--state-dir", str(guard_home / "native-runtime"), "--dry-run")]


@pytest.mark.parametrize(
    "answer",
    [
        {"state": "serving", "stuck_workers": 0, "workers": 15, "stopped": False},
        {"state": "absent", "stuck_workers": 0, "workers": 0, "stopped": False},
        {"state": "unanswered", "stuck_workers": 0, "workers": 0, "stopped": False},
        None,
    ],
)
def test_a_serving_or_unreachable_resident_keeps_the_daemon_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: dict[str, object] | None
) -> None:
    guard_home = _guard_home(tmp_path)
    _runtime(monkeypatch, tmp_path, answer)

    result = repair_engine._daemon_result(guard_home, home_dir=tmp_path, dry_run=False)

    assert result == {"step": "daemon", "runtime_status": "current"}


def test_a_stuck_resident_that_would_not_stop_fails_the_daemon_step(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    guard_home = _guard_home(tmp_path)
    _runtime(
        monkeypatch,
        tmp_path,
        {
            "state": "stuck",
            "stuck_workers": 15,
            "workers": 15,
            "stopped": False,
            "stop_error": "native_resident_generation_changed",
        },
    )

    result = repair_engine._daemon_result(guard_home, home_dir=tmp_path, dry_run=False)

    assert result["step"] == "daemon"
    assert result["error_type"] == "StuckResidentNotStoppedError"
    assert "native_resident_generation_changed" in str(result["error_message"])
    assert "runtime_status" not in result

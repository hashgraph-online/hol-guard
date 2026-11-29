"""`hol-guard browser status|sites|grants` hands every argument to the native runtime."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import browser_explain_command
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

RUNTIME = "/synthetic/hol-guard-runtime"


def _forward(monkeypatch: pytest.MonkeyPatch, *, available: bool = True) -> list[list[str]]:
    calls: list[list[str]] = []
    status = SimpleNamespace(
        available=available,
        compatible=available,
        identity=SimpleNamespace(path=RUNTIME) if available else None,
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)

    def run(argv: list[str], *, check: bool) -> SimpleNamespace:
        assert check is False
        calls.append(list(argv))
        return SimpleNamespace(returncode=3)

    monkeypatch.setattr(browser_explain_command.subprocess, "run", run)
    return calls


def test_a_change_forwards_its_words_flags_and_guard_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    words = ["guard", "browser", "sites", "block", "https://shop.example.test", "--yes", "--json"]
    status = cli.main([*words, "--guard-home", str(tmp_path)])
    assert status == 3
    assert calls == [
        [
            RUNTIME,
            "browser-state",
            "--guard-home",
            str(tmp_path),
            "sites",
            "block",
            "https://shop.example.test",
            "--yes",
            "--json",
        ]
    ]


def test_help_is_the_runtimes_and_needs_no_guard_home(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _forward(monkeypatch)
    cli.main(["guard", "browser", "grants", "--help"])
    assert calls == [[RUNTIME, "browser-state", "grants", "--help"]]


def test_no_runtime_is_a_refusal_not_a_python_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    calls = _forward(monkeypatch, available=False)
    status = cli.main(["guard", "browser", "status", "--json", "--guard-home", str(tmp_path)])
    assert status == 2
    assert calls == []
    answer = json.loads(capsys.readouterr().out)
    assert answer["error"]["code"] == "native_runtime_unavailable"


def test_the_runtime_reports_a_stopped_daemon(tmp_path: Path) -> None:
    status = native_runtime_status()
    if not (status.available and status.compatible and status.identity is not None):
        pytest.skip("native runtime not built in this environment")
    argv = [str(status.identity.path), "browser-state", "--guard-home", str(tmp_path), "grants", "list", "--json"]
    completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert completed.returncode == 2
    answer = json.loads(completed.stdout)
    assert answer == {
        "ok": False,
        "error": {"code": "daemon_unavailable", "message": "Guard daemon authority is unavailable"},
    }


@pytest.mark.parametrize("words", [["sites", "--json", "list"], ["sites", "list", "--json"]])
def test_a_trailing_json_keeps_the_refusal_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path, words: list[str]
) -> None:
    _forward(monkeypatch, available=False)
    assert cli.main(["guard", "browser", *words, "--guard-home", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "native_runtime_unavailable"

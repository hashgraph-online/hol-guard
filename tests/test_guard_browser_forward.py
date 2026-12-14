"""`hol-guard browser` hands every argument to the native runtime's `browser` command."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import browser_command
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

RUNTIME = "/synthetic/hol-guard-runtime"
PLAYWRIGHT = "browser.playwright-mcp"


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

    monkeypatch.setattr(browser_command.subprocess, "run", run)
    return calls


def test_a_change_forwards_its_words_flags_and_guard_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    words = ["guard", "browser", "sites", "block", "https://shop.example.test", "--yes", "--json"]
    status = cli.main([*words, "--guard-home", str(tmp_path)])
    assert status == 3
    assert calls == [
        [
            RUNTIME,
            "browser",
            "--guard-home",
            str(tmp_path),
            "sites",
            "block",
            "https://shop.example.test",
            "--yes",
            "--json",
        ]
    ]


def test_explain_forwards_its_options_unchanged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    words = ["explain", "--driver", PLAYWRIGHT, "--tool", "browser_snapshot", "--args", '{"depth": 2}', "--json"]
    assert cli.main(["guard", "browser", *words, "--guard-home", str(tmp_path)]) == 3
    assert calls == [[RUNTIME, "browser", "--guard-home", str(tmp_path), *words]]


def test_report_prompt_gets_the_resolved_guard_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    assert cli.main(["guard", "browser", "report-prompt", "req-1", "--guard-home", str(tmp_path)]) == 3
    assert calls == [[RUNTIME, "browser", "--guard-home", str(tmp_path), "report-prompt", "req-1"]]


@pytest.mark.parametrize("words", [["grants", "--help"], ["explain", "-h"], ["--help"]])
def test_help_is_the_runtimes_and_needs_no_guard_home(monkeypatch: pytest.MonkeyPatch, words: list[str]) -> None:
    calls = _forward(monkeypatch)
    cli.main(["guard", "browser", *words])
    assert calls == [[RUNTIME, "browser", *words]]


def test_no_runtime_is_a_refusal_not_a_python_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    calls = _forward(monkeypatch, available=False)
    status = cli.main(["guard", "browser", "status", "--json", "--guard-home", str(tmp_path)])
    assert status == 2
    assert calls == []
    answer = json.loads(capsys.readouterr().out)
    assert answer["error"]["code"] == "native_runtime_unavailable"


def test_a_text_refusal_goes_to_the_supplied_error_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import io

    _forward(monkeypatch, available=False)
    args = argparse.Namespace(browser_args=["explain", "--driver", PLAYWRIGHT, "--tool", "t"])
    out, err = io.StringIO(), io.StringIO()
    assert browser_command.run_browser_command(args, output_stream=out, error_stream=err) == 2
    assert out.getvalue() == ""
    assert err.getvalue().startswith("native_runtime_unavailable:")


@pytest.mark.parametrize("words", [["sites", "--json", "list"], ["sites", "list", "--json"]])
def test_a_trailing_json_keeps_the_refusal_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path, words: list[str]
) -> None:
    _forward(monkeypatch, available=False)
    assert cli.main(["guard", "browser", *words, "--guard-home", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "native_runtime_unavailable"


def _native() -> str:
    status = native_runtime_status()
    if not (status.available and status.compatible and status.identity is not None):
        pytest.skip("native runtime not built in this environment")
    return str(status.identity.path)


def test_the_runtime_reports_a_stopped_daemon(tmp_path: Path) -> None:
    argv = [_native(), "browser", "--guard-home", str(tmp_path), "grants", "list", "--json"]
    completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert completed.returncode == 2
    answer = json.loads(completed.stdout)
    assert answer == {
        "ok": False,
        "error": {"code": "daemon_unavailable", "message": "Guard daemon authority is unavailable"},
    }


def test_shipped_profiles_explain_through_the_native_runtime(tmp_path: Path) -> None:
    runtime = _native()
    argv = [runtime, "browser", "--guard-home", str(tmp_path), "explain", "--driver", PLAYWRIGHT]
    completed = subprocess.run([*argv, "--tool", "browser_snapshot", "--json"], capture_output=True, text=True)
    result = json.loads(completed.stdout)
    assert (completed.returncode, result["action"]["intent"]) == (0, "browser.inspect")
    assert result["grant"]["eligible"] is True
    evaluate = ["--tool", "browser_evaluate", "--args", '{"function": "() => 1"}', "--json"]
    completed = subprocess.run([*argv, *evaluate], capture_output=True, text=True)
    result = json.loads(completed.stdout)
    assert result["decision"]["action"] not in {"allow", "warn"}
    assert result["grant"]["eligible"] is False

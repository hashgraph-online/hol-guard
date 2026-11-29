"""`hol-guard integrations list|status|connect|disconnect|test|settings` hand every word to the runtime."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import integrations_command
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

RUNTIME = "/synthetic/hol-guard-runtime"
SHIELD = "provider.exampleshield"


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

    monkeypatch.setattr(integrations_command.subprocess, "run", run)
    return calls


def test_options_before_the_provider_forward_unchanged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    words = ["--key-stdin", "--share", "page_title", SHIELD, "--yes", "--json"]
    status = cli.main(["guard", "integrations", "connect", *words, "--guard-home", str(tmp_path)])
    assert status == 3
    assert calls == [[RUNTIME, "integrations-providers", "--guard-home", str(tmp_path), "connect", *words]]


def test_settings_pairs_reach_the_runtime(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    words = [SHIELD, "--effect", "browser.origin-reputation", "observe", "--enforce-blocks", "off"]
    cli.main(["guard", "integrations", "settings", *words, f"--guard-home={tmp_path}"])
    assert calls == [[RUNTIME, "integrations-providers", "--guard-home", str(tmp_path), "settings", *words]]


def test_help_is_the_runtimes_and_needs_no_guard_home(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _forward(monkeypatch)
    cli.main(["guard", "integrations", "test", "-h"])
    assert calls == [[RUNTIME, "integrations-providers", "test", "-h"]]


def test_no_runtime_is_a_refusal_not_a_python_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    calls = _forward(monkeypatch, available=False)
    status = cli.main(["guard", "integrations", "list", "--json", "--guard-home", str(tmp_path)])
    assert status == 2
    assert calls == []
    answer = json.loads(capsys.readouterr().out)
    assert answer["error"]["code"] == "native_runtime_unavailable"


def test_conformance_stays_with_its_own_parser(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = _forward(monkeypatch)
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}", encoding="utf-8")

    def refuse(line: str, *, command: str = "provider-conformance") -> dict[str, object]:
        return {"ok": False, "error": {"code": "manifest_invalid"}}

    monkeypatch.setattr(integrations_command, "_native_request", refuse)
    assert cli.main(["guard", "integrations", "conformance", str(manifest), "--json"]) == 2
    assert calls == []


def test_the_runtime_reports_a_stopped_daemon(tmp_path: Path) -> None:
    status = native_runtime_status()
    if not (status.available and status.compatible and status.identity is not None):
        pytest.skip("native runtime not built in this environment")
    argv = [str(status.identity.path), "integrations-providers", "--guard-home", str(tmp_path), "list", "--json"]
    completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert completed.returncode == 2
    assert json.loads(completed.stdout)["error"]["code"] == "daemon_unavailable"


def test_a_piped_key_with_a_bad_provider_id_is_refused_by_the_runtime(tmp_path: Path) -> None:
    status = native_runtime_status()
    if not (status.available and status.compatible and status.identity is not None):
        pytest.skip("native runtime not built in this environment")
    argv = [
        str(status.identity.path),
        "integrations-providers",
        "--guard-home",
        str(tmp_path),
        "connect",
        "not-a-provider",
        "--key-stdin",
        "--json",
    ]
    completed = subprocess.run(argv, input="fixture-key\n", capture_output=True, text=True, check=False)
    assert completed.returncode == 2
    assert json.loads(completed.stdout)["error"]["code"] == "not_found"

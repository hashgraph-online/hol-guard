"""`hol-guard secrets` hands every argument to the native runtime's `secrets` command."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import secrets_command

RUNTIME = "/synthetic/hol-guard-runtime"
REFERENCE = "guard-secret://native/example-scope/example-name"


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

    monkeypatch.setattr(secrets_command.subprocess, "run", run)
    return calls


@pytest.mark.parametrize(
    "words",
    [
        ["metadata", REFERENCE, "--json"],
        ["set", REFERENCE, "--value-stdin"],
        ["delete", "--json", REFERENCE],
        ["exec", "--sink", "stdin", REFERENCE, "tool", "--json", "-x"],
        ["set", "--help"],
        ["--help"],
    ],
)
def test_every_word_goes_to_the_runtime_unchanged(monkeypatch: pytest.MonkeyPatch, words: list[str]) -> None:
    calls = _forward(monkeypatch)
    assert cli.main(["guard", "secrets", *words]) == 3
    assert calls == [[RUNTIME, "secrets", *words]]


def test_no_runtime_is_a_json_refusal_not_a_python_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = _forward(monkeypatch, available=False)
    assert cli.main(["guard", "secrets", "metadata", REFERENCE, "--json"]) == 2
    assert calls == []
    answer = json.loads(capsys.readouterr().out)
    assert answer["error"]["code"] == "native_runtime_unavailable"


def test_a_text_refusal_goes_to_the_supplied_error_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    _forward(monkeypatch, available=False)
    output, errors = io.StringIO(), io.StringIO()
    args = SimpleNamespace(secrets_args=["metadata", REFERENCE])
    assert secrets_command.run_secrets_command(args, output_stream=output, error_stream=errors) == 2
    assert output.getvalue() == ""
    assert errors.getvalue().startswith("native_runtime_unavailable: ")

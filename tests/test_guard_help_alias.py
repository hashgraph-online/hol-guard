"""Focused compatibility tests for conventional Guard help commands."""

from __future__ import annotations

import argparse
import sys

import pytest

from codex_plugin_scanner.cli import main


def test_hol_guard_help_alias_shows_root_help(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["hol-guard"])

    with pytest.raises(SystemExit) as exc_info:
        main(["help"])

    assert exc_info.value.code == 0
    output = capsys.readouterr().out
    assert "usage: hol-guard" in output
    assert "dashboard" in output


def test_hol_guard_help_alias_shows_command_help(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["hol-guard"])

    with pytest.raises(SystemExit) as exc_info:
        main(["help", "dashboard"])

    assert exc_info.value.code == 0
    output = capsys.readouterr().out
    assert "usage: hol-guard dashboard" in output


@pytest.mark.parametrize(
    ("requested", "routed"),
    ((["help", "secrets"], ["--help"]), (["help", "secrets", "scan"], ["scan", "--help"])),
)
def test_hol_guard_help_alias_preserves_secrets_routing(monkeypatch, requested, routed) -> None:
    calls: list[tuple[list[str], str]] = []
    monkeypatch.setattr(sys, "argv", ["hol-guard"])
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.secrets.cli.main",
        lambda argv, *, program_name: calls.append((argv, program_name)) or 0,
    )

    assert main(requested) == 0
    assert calls == [(routed, "hol-guard secrets")]


def test_new_secret_commands_use_the_guard_parser(monkeypatch) -> None:
    captured: list[str] = []
    parser = argparse.ArgumentParser(prog="hol-guard")
    commands = parser.add_subparsers(dest="guard_command")
    secrets = commands.add_parser("secrets")
    secret_commands = secrets.add_subparsers(dest="secrets_command")
    metadata = secret_commands.add_parser("metadata")
    metadata.add_argument("reference")
    metadata.add_argument("--json", action="store_true")
    monkeypatch.setattr(sys, "argv", ["hol-guard"])
    monkeypatch.setattr("codex_plugin_scanner.cli._build_parser", lambda *_args, **_kwargs: parser)
    monkeypatch.setattr("codex_plugin_scanner.cli._load_guard_command_hub", lambda: None)
    monkeypatch.setattr(
        "codex_plugin_scanner.cli.run_guard_command",
        lambda args: captured.append(args.secrets_command) or 0,
    )

    assert main(["secrets", "metadata", "guard-secret://native/example-scope/api-token", "--json"]) == 0
    assert captured == ["metadata"]

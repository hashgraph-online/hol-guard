"""Scanner CLI returns a controlled failure when native evidence is unavailable."""

import argparse

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.ecosystems.native_projection import NativeEcosystemUnavailableError


@pytest.mark.parametrize("command", ["verify", "doctor"])
def test_required_native_discovery_failure_is_controlled(command, monkeypatch, capsys):
    def unavailable(_args):
        raise NativeEcosystemUnavailableError("native ecosystem unavailable")

    monkeypatch.setattr(cli, f"_run_{command}", unavailable)
    assert cli._dispatch_scanner_command(argparse.Namespace(command=command), argparse.ArgumentParser()) == 2
    assert "could not finish: native ecosystem unavailable" in capsys.readouterr().err

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep
from tests.test_guard_hook_removal import _remove_args, _write_settings


def test_summary_outage_excludes_diagnostics_and_preserves_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    render = Mock(side_effect=RuntimeError("private runtime diagnostic"))
    monkeypatch.setattr(hook_removal_sweep, "removal_summary", render)
    report = {
        "status": "partial",
        "backup_dir": "copies",
        "harnesses": [{"harness": "pi", "error": "private diagnostic"}],
        "daemon": {"error": "private error"},
    }
    expected = {"status": "partial", "backup_dir": "copies", "harnesses": [{"harness": "pi"}]}
    assert json.loads(hook_removal.format_removal_summary(report)) == expected
    render.assert_called_once_with(expected)


def test_summary_uses_tentative_directory_without_claiming_a_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    render = Mock(side_effect=RuntimeError("renderer unavailable"))
    monkeypatch.setattr(hook_removal_sweep, "removal_summary", render)
    report = {
        "status": "partial",
        "outcome_unconfirmed": True,
        "backup_dir": None,
        "possible_backup_dir": "planned-copies",
    }
    assert json.loads(hook_removal.format_removal_summary(report)) == report
    render.assert_called_once_with({**report, "backup_dir": "planned-copies"})


def test_cli_hooks_remove_dry_run_lists_harness_without_edits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    original = settings.read_bytes()
    assert main(_remove_args(home, guard_home, "--dry-run")) == 0
    assert "Dry run. Guard hooks would be removed from 1 app(s): claude-code." in capsys.readouterr().out
    assert settings.read_bytes() == original

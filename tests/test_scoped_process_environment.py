from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

from ci.native_runtime.scoped_process_environment import apply_process_environment


def test_restore_puts_back_changed_and_removes_added_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOPED_ENV_KEPT", "before")
    monkeypatch.delenv("SCOPED_ENV_ADDED", raising=False)

    restore = apply_process_environment({"SCOPED_ENV_KEPT": "during", "SCOPED_ENV_ADDED": "new"})
    assert os.environ["SCOPED_ENV_KEPT"] == "during"
    assert os.environ["SCOPED_ENV_ADDED"] == "new"

    restore()
    assert os.environ["SCOPED_ENV_KEPT"] == "before"
    assert "SCOPED_ENV_ADDED" not in os.environ


def test_no_environment_changes_nothing() -> None:
    before = dict(os.environ)
    apply_process_environment(None)()
    assert dict(os.environ) == before


def test_restore_forgets_a_temporary_folder_cached_during_the_step(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("tempfile.tempdir", None)
    step_temp = tmp_path / "step-temp"
    step_temp.mkdir()

    restore = apply_process_environment({"TEMP": str(step_temp), "TMP": str(step_temp), "TMPDIR": str(step_temp)})
    assert tempfile.gettempdir() == str(step_temp)
    restore()
    step_temp.rmdir()

    assert tempfile.tempdir is None
    assert tempfile.gettempdir() != str(step_temp)

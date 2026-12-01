"""Regression coverage for the Windows Gauntlet virtualenv launcher fixture."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import realism_fixtures


@pytest.mark.parametrize("launcher_name", ["python.exe", "venvlauncher.exe"])
def test_windows_fixture_copies_both_python_launcher_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, launcher_name: str
) -> None:
    # Emulate only the platform check, not pathlib's host filesystem semantics.
    monkeypatch.setattr(realism_fixtures, "os", SimpleNamespace(name="nt"))
    base = tmp_path / "base" / "python.exe"
    launcher = base.parent / "Lib" / "venv" / "scripts" / "nt" / launcher_name
    launcher.parent.mkdir(parents=True)
    payload = b"synthetic fixture launcher"
    launcher.write_bytes(payload)

    venv = tmp_path / "fixture-venv"
    realism_fixtures._copy_windows_interpreter(venv, base)

    for name in ("python.exe", "python3.exe"):
        assert (venv / "bin" / name).read_bytes() == payload

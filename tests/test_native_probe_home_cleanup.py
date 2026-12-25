from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from scripts import native_probe_home_cleanup
from scripts.native_probe_home_cleanup import clean_up_released_folder, released_folder


def test_cleanup_waits_for_the_last_helper_to_release_the_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tempfile.TemporaryDirectory(dir=tmp_path)
    remove = folder.cleanup
    attempts: list[int] = []

    def busy_twice() -> None:
        attempts.append(1)
        if len(attempts) < 3:
            raise PermissionError(13, "file is in use", "guard.db")
        remove()

    monkeypatch.setattr(folder, "cleanup", busy_twice)
    monkeypatch.setattr(native_probe_home_cleanup.time, "sleep", lambda _seconds: None)

    with folder as temporary:
        (Path(temporary) / "guard.db").write_bytes(b"")
        clean_up_released_folder(folder)
        assert len(attempts) == 3
        assert not Path(temporary).exists()


def test_cleanup_still_fails_when_the_folder_stays_in_use(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tempfile.TemporaryDirectory(dir=tmp_path)

    def always_busy() -> None:
        raise PermissionError(13, "file is in use", "guard.db")

    with monkeypatch.context() as patched:
        patched.setattr(folder, "cleanup", always_busy)
        with pytest.raises(PermissionError, match="file is in use"):
            clean_up_released_folder(folder, timeout_seconds=0.0)
    folder.cleanup()


def test_released_folder_is_gone_after_success_and_after_a_failure(tmp_path: Path) -> None:
    with released_folder(prefix="probe-", parent=tmp_path) as temporary:
        (Path(temporary) / "guard.db").write_bytes(b"")
    with pytest.raises(RuntimeError, match="probe failed"), released_folder(prefix="probe-", parent=tmp_path):
        raise RuntimeError("probe failed")
    assert list(tmp_path.iterdir()) == []


def test_a_held_file_does_not_hide_why_the_probe_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def always_busy(_folder: object) -> None:
        raise PermissionError(13, "file is in use", "guard.db")

    with monkeypatch.context() as patched:
        patched.setattr(tempfile.TemporaryDirectory, "cleanup", always_busy)
        with (
            pytest.raises(RuntimeError, match="policy_not_ready"),
            released_folder(prefix="probe-", parent=tmp_path),
        ):
            raise RuntimeError("policy_not_ready")

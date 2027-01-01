"""Scanner compatibility must require positive absence, not failed validation."""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.native_runtime_absence import native_runtime_hostless


@pytest.fixture
def candidate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bundled = tmp_path / "_native" / "fixture-runtime"
    monkeypatch.setattr(native_runtime, "native_mode", lambda: "auto")
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: bundled)
    monkeypatch.setattr(native_runtime, "_runtime_candidates", lambda: (bundled,))
    return bundled


@pytest.mark.parametrize("state", ["absent", "empty_directory", "file", "directory", "manifest", "unreadable"])
def test_positive_runtime_absence(candidate: Path, monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    if state != "absent":
        candidate.parent.mkdir()
    if state == "file":
        candidate.write_bytes(b"invalid executable")
    elif state == "directory":
        candidate.mkdir()
    elif state == "manifest":
        candidate.with_name("runtime-manifest.json").write_text("{}", encoding="utf-8")
    elif state == "unreadable":
        original = Path.lstat

        def lstat(path):
            if path == candidate:
                raise OSError(errno.EACCES, "synthetic unreadable runtime")
            return original(path)

        monkeypatch.setattr(Path, "lstat", lstat)
    assert native_runtime_hostless() is (state in ("absent", "empty_directory"))


def test_force_mode_is_not_hostless(candidate: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(native_runtime, "native_mode", lambda: "force")
    assert not native_runtime_hostless()


def test_dangling_runtime_is_not_absent(candidate: Path) -> None:
    candidate.parent.mkdir()
    try:
        candidate.symlink_to(candidate.parent / "missing")
    except OSError:
        pytest.skip("symlink creation unavailable")
    assert not native_runtime_hostless()

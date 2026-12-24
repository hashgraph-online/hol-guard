"""Keep Windows path and handle metadata comparable without weakening identity."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.ci import source_ids


def _stat(**overrides: int) -> SimpleNamespace:
    fields = {
        "st_dev": 11,
        "st_ino": 22,
        "st_mode": 0o100666,
        "st_nlink": 1,
        "st_size": 3,
        "st_mtime_ns": 44,
        "st_ctime_ns": 55,
        "st_birthtime_ns": 55,
    }
    return SimpleNamespace(**(fields | overrides))


def test_windows_open_compares_creation_time_but_keeps_actual_descriptor_change_time(monkeypatch) -> None:
    monkeypatch.setattr(source_ids, "os", SimpleNamespace(name="nt"))
    path = _stat()
    handle = _stat(st_ctime_ns=66)
    assert source_ids._identity(path, across_open=True) == source_ids._identity(handle, across_open=True)
    assert source_ids._identity(path) != source_ids._identity(handle)
    assert source_ids._identity(handle) != source_ids._identity(_stat(st_ctime_ns=77))
    for field in ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_birthtime_ns"):
        changed = _stat(st_ctime_ns=66, **{field: getattr(handle, field) + 1})
        assert source_ids._identity(path, across_open=True) != source_ids._identity(changed, across_open=True), field
    del handle.st_birthtime_ns
    with pytest.raises(source_ids.SourceIdentityError, match="Windows birthtime unavailable"):
        source_ids._identity(handle, across_open=True)


def test_unix_open_still_compares_ctime(monkeypatch) -> None:
    monkeypatch.setattr(source_ids, "os", SimpleNamespace(name="posix"))
    path = _stat()
    handle = _stat(st_ctime_ns=66)
    assert source_ids._identity(path, across_open=True) != source_ids._identity(handle, across_open=True)


def test_snapshot_read_rejects_a_changed_descriptor_even_with_same_birthtime(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "snapshot.json"
    path.write_bytes(b"original")
    real_fstat = os.fstat
    calls = 0

    def fstat(fd: int) -> SimpleNamespace:
        nonlocal calls
        actual = real_fstat(fd)
        calls += 1
        details = {
            name: getattr(actual, name)
            for name in ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        }
        if hasattr(actual, "st_birthtime_ns"):
            details["st_birthtime_ns"] = actual.st_birthtime_ns
        if calls > 1:
            details["st_ctime_ns"] += 1
        return SimpleNamespace(**details)

    monkeypatch.setattr(source_ids.os, "fstat", fstat)
    with pytest.raises(source_ids.SourceIdentityError, match="source record identity changed"):
        source_ids._read_identity_file(path, 100)


@pytest.mark.skipif(
    os.name != "nt" or sys.version_info[:2] != (3, 12),
    reason="real Windows CPython 3.12 path versus handle change-time semantics",
)
def test_actual_windows_312_changed_file_is_same_source_and_snapshot(tmp_path: Path) -> None:
    root = tmp_path.resolve(strict=True)
    path = root / "source.txt"
    path.write_bytes(b"initial")
    time.sleep(0.02)
    path.write_bytes(b"current physical bytes")
    path_info = path.lstat()
    with path.open("rb") as stream:
        handle_info = os.fstat(stream.fileno())
    assert path_info.st_ctime_ns == path_info.st_birthtime_ns
    assert handle_info.st_ctime_ns != handle_info.st_birthtime_ns
    assert source_ids._identity(path_info, across_open=True) == source_ids._identity(handle_info, across_open=True)
    observed = source_ids._observe_path(root, path.name)
    assert source_ids._regular_id(root, path.name, observed).startswith("file ")
    assert source_ids._read_identity_file(path, 100) == b"current physical bytes"

"""The hijack check reads a SQLite index that a running Guard has partly locked on Windows."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_hijack_leaks as leaks
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


@pytest.fixture
def locked_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An index no plain read may touch, as on Windows while SQLite holds its locks."""

    path = tmp_path / "guard.db-shm"
    path.write_bytes(bytes(32_768))
    plain = Path.read_bytes

    def refuse(self: Path) -> bytes:
        if self == path:
            raise PermissionError(13, "locked")
        return plain(self)

    monkeypatch.setattr(Path, "read_bytes", refuse)
    monkeypatch.setattr(leaks, "ON_WINDOWS", True)
    return path


def test_an_index_guard_deletes_on_its_way_out_was_already_read(locked_index: Path) -> None:
    assert leaks.written_down_after([locked_index.parent], locked_index.unlink) == []


@pytest.mark.parametrize("offset", [0, 90, 136, 20_000])
def test_an_unsent_value_in_a_locked_index_is_found(locked_index: Path, offset: int) -> None:
    content = bytearray(32_768)
    value = leaks.UNSENT["page"].encode()
    content[offset : offset + len(value)] = value
    locked_index.write_bytes(content)
    assert leaks.written_down_after([locked_index.parent], locked_index.unlink) == ["page"]


def test_no_unsent_value_fits_in_the_locked_bytes() -> None:
    assert all(len(value) > len(leaks._SHM_LOCKS) for value in leaks.UNSENT.values())


def test_any_other_locked_file_that_vanishes_still_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "guard.log"
    path.write_text("text", encoding="utf-8")

    def refuse(self: Path) -> bytes:
        raise PermissionError(13, "locked")

    monkeypatch.setattr(Path, "read_bytes", refuse)
    monkeypatch.setattr(leaks, "ON_WINDOWS", True)
    with pytest.raises(RuntimeError, match=r"guard\.log"):
        leaks.written_down_after([tmp_path], path.unlink)

"""The suite skips the physical flush but still rejects a bad descriptor."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.disk_sync import checked_without_flushing


def test_the_suite_uses_the_checked_replacement() -> None:
    assert os.fsync is checked_without_flushing


def test_open_files_and_descriptors_are_accepted(tmp_path: Path) -> None:
    with (tmp_path / "record").open("wb") as stream:
        os.fsync(stream)
        os.fsync(stream.fileno())


def test_a_closed_descriptor_still_fails(tmp_path: Path) -> None:
    descriptor = os.open(tmp_path / "record", os.O_CREAT | os.O_WRONLY)
    os.close(descriptor)
    with pytest.raises(OSError):
        os.fsync(descriptor)

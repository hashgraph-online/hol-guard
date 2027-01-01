"""Positive filesystem capability evidence for a private hard-link probe."""

import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import sqlite_fresh_initializer as initializer


@pytest.mark.skipif(os.name != "posix", reason="POSIX device identity")
@pytest.mark.parametrize(
    ("kind", "device_matches", "duplicate", "expected"),
    [
        ("vfat", True, False, True),
        ("msdos", True, False, True),
        ("exfat", True, False, True),
        ("ext4", True, False, False),
        ("vfat", False, False, False),
        ("vfat", True, True, False),
    ],
)
def test_fat_mount_requires_positive_closest_device_proof(
    tmp_path, monkeypatch, kind, device_matches, duplicate, expected
):
    root = tmp_path / "with space"
    root.mkdir()
    device = root.stat().st_dev
    device_name = f"{os.major(device)}:{os.minor(device)}" if device_matches else "999:999"
    mount = str(root).replace(" ", r"\040")
    row = f"24 1 {device_name} / {mount} rw - {kind} synthetic rw\n"
    contents = row * (2 if duplicate else 1)
    monkeypatch.setattr(initializer.sys, "platform", "linux")
    original = Path.read_text

    def read(path, *args, **kwargs):
        if path == Path("/proc/self/mountinfo"):
            return contents
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    assert initializer._linux_fat_mount(root) is expected

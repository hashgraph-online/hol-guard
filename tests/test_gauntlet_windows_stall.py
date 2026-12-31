"""The Windows lock that keeps a reader of one file waiting."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet.windows_stall import StalledFile


@pytest.mark.skipif(os.name == "nt", reason="the lock exists on Windows")
def test_other_platforms_have_no_such_lock(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="only Windows"):
        StalledFile(tmp_path / "rules.json")


@pytest.mark.skipif(os.name != "nt", reason="needs a Windows file lock")
def test_a_reader_waits_until_the_file_is_released(tmp_path: Path) -> None:
    rules = tmp_path / "rules.json"
    rules.write_text("good", encoding="utf-8")
    held = StalledFile(rules)
    reader = subprocess.Popen(
        [sys.executable, "-I", "-c", "import sys; print(open(sys.argv[1]).read())", str(rules)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            reader.wait(timeout=3)
    finally:
        held.release()
    output, _ = reader.communicate(timeout=20)
    assert output.strip() == "good"
    assert rules.read_text(encoding="utf-8") == "good"

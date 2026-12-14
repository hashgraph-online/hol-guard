"""The Pi extension marks a default-spelled APPDATA the way the Rust hook stamp does."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from tests.test_hook_cargo_home_default import _pi_execution_environment

# Mirrors guard_contracts::appdata_default: absolute values only, and on
# Windows separators and ASCII letter case fold.
POSIX_CASES = [
    ("/Users/dev", "/Users/dev/AppData/Roaming", True),
    ("/Users/dev/", "/Users/dev/AppData/Roaming/", True),
    ("/Users/dev", "/Users/dev/appdata/roaming", False),
    ("/Users/dev", "/Users/dev/AppData/Local", False),
    ("/Users/dev", "/opt/AppData/Roaming", False),
    ("Users/dev", "Users/dev/AppData/Roaming", False),
    ("/Users/dev", "", False),
    ("/Users/dev", None, False),
    (None, "/Users/dev/AppData/Roaming", False),
]
WINDOWS_CASES = [
    ("C:\\fixture\\home", "C:\\fixture\\home\\AppData\\Roaming", True),
    ("C:\\fixture\\home\\", "c:/fixture/home/appdata/roaming/", True),
    ("C:\\fixture\\home", "C:\\fixture\\home\\AppData\\Local", False),
    ("C:\\fixture\\home", "D:\\fixture\\home\\AppData\\Roaming", False),
    ("fixture\\home", "fixture\\home\\AppData\\Roaming", False),
    ("C:\\fixture\\home", None, False),
]


@pytest.mark.skipif(shutil.which("node") is None, reason="the Pi extension runs under node")
def test_pi_sender_marks_only_a_default_appdata(tmp_path: Path) -> None:
    cases = WINDOWS_CASES if os.name == "nt" else POSIX_CASES
    for index, (home, appdata, expected) in enumerate(cases):
        case_root = tmp_path / str(index)
        case_root.mkdir()
        context = _pi_execution_environment(case_root, home, None, appdata=appdata)
        assert ("appdata_default" in context) is expected, (home, appdata)
        if expected:
            assert context["appdata_default"] is True
        if appdata:
            assert appdata not in str(context.get("environment_names", []))

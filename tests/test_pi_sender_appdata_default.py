"""The Pi extension marks a default-spelled APPDATA the way the Rust hook stamp does."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.pi_extension_template import _harness_lines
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


_PROFILE = "C:/Users/sample/"
_DRIVE = {"HOMEDRIVE": "C:", "HOMEPATH": "\\Users\\sample"}
SENDER_ENVIRONMENTS = [
    # Two spellings of one folder agree.
    ("win32", {"USERPROFILE": _PROFILE, **_DRIVE}, _PROFILE, ["HOMEDRIVE", "HOMEPATH", "USERPROFILE"]),
    ("win32", {"USERPROFILE": "D:/", "HOMEDRIVE": "D:", "HOMEPATH": "\\"}, "D:/", None),
    # Two folders give no home, and `D:` is not the root of that drive.
    ("win32", {"USERPROFILE": "D:\\profile", **_DRIVE}, None, None),
    ("win32", {"USERPROFILE": "D:\\", "HOMEDRIVE": "D:"}, None, None),
    # Names that come and go within a session are left out, as the native stamp does.
    ("win32", {"Path": "t", "cursor_Transcript_path": "x", "Hol_Guard_Hook_Handed_Off": "1"}, None, ["PATH"]),
    ("darwin", {"HOME": "/a", "CURSOR_TRANSCRIPT_PATH": "x"}, "/a", ["HOME"]),
    ("darwin", {"HOME": "/a", "cursor_transcript_path": "x"}, "/a", ["HOME", "cursor_transcript_path"]),
]


@pytest.mark.skipif(shutil.which("node") is None, reason="the Pi extension runs under node")
@pytest.mark.parametrize("harness", ["pi", "omp"])
def test_pi_sender_reads_the_session_as_the_native_stamp_does(harness: str) -> None:
    source = "\n".join(_harness_lines("active", harness))
    start = source.index("  const activeEnvironment = Object.create(null);")
    reader = source[start : source.index("  const environmentNames = ", start)]
    program = (
        "const read = (platform, env) => { const process = { platform, env };\n"
        f"{reader}\nreturn [environmentHome, Object.keys(activeEnvironment).sort()]; }};\n"
        f"const rows = {json.dumps([row[:2] for row in SENDER_ENVIRONMENTS])};\n"
        "console.log(JSON.stringify(rows.map(([platform, env]) => read(platform, env))));\n"
    )
    ran = subprocess.run(["node", "-e", program], capture_output=True, text=True, check=True, timeout=30)
    for (platform, environment, home, names), read in zip(SENDER_ENVIRONMENTS, json.loads(ran.stdout), strict=True):
        assert read[0] == home, (platform, environment)
        assert names is None or read[1] == names, (platform, environment)

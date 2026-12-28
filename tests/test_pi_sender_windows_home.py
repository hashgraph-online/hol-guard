"""The Pi extension names a Windows session's home folder the way the Rust hook stamp does."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests import pi_extension_template

HOME = "C:\\fixture\\home"
OTHER = "D:\\elsewhere"
ROAMING = f"{HOME}\\AppData\\Roaming"
CARGO = f"{HOME}\\.cargo"
READ = ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "CARGO_HOME")

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="the Pi extension runs under node")


def _environment(tmp_path: Path, variables: dict[str, str], *, platform: str = "win32") -> dict[str, object]:
    variant = pi_extension_template._harness_lines("active", "omp")
    lines = [line for line in variant if not line.startswith(("@@begin ", "@@end "))]
    start = lines.index("  const activeEnvironment = Object.create(null);")
    end = lines.index("  let serializedPayload = '';", start)
    script = tmp_path / "pi-environment.mjs"
    script.write_text(
        'import { createHash } from "node:crypto";\n'
        "const payload = {};\n"
        f"Object.defineProperty(process, 'platform', {{ value: {json.dumps(platform)} }});\n"
        f"for (const name of {json.dumps(READ)}) delete process.env[name];\n"
        f"Object.assign(process.env, {json.dumps(variables)});\n"
        + "\n".join(lines[start:end])
        + "\nconsole.log(JSON.stringify(payloadToSend.guard_execution_environment));\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        ["node", str(script)], env=dict(os.environ), capture_output=True, text=True, timeout=30, check=True
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize(
    ("variables", "expected"),
    [
        ({"USERPROFILE": HOME}, HOME),
        ({"USERPROFILE": HOME, "HOMEDRIVE": "C:", "HOMEPATH": "\\fixture\\home"}, HOME),
        ({"USERPROFILE": HOME, "HOMEDRIVE": "c:", "HOMEPATH": "\\Fixture\\HOME"}, HOME),
        ({"USERPROFILE": HOME, "HOMEDRIVE": "D:", "HOMEPATH": "\\elsewhere"}, None),
        ({"HOMEDRIVE": "C:", "HOMEPATH": "\\fixture\\home"}, None),
        ({"HOME": OTHER, "USERPROFILE": HOME}, OTHER),
        ({}, None),
    ],
)
def test_home_is_the_one_folder_every_program_would_use(
    tmp_path: Path, variables: dict[str, str], expected: str | None
) -> None:
    assert _environment(tmp_path, variables)["home"] == expected


@pytest.mark.parametrize(
    ("variables", "marked"),
    [
        ({"USERPROFILE": HOME}, True),
        ({"HOME": "c:/fixture/home/", "USERPROFILE": HOME}, True),
        # Nothing says which folder Guard reads.
        ({"HOME": HOME}, False),
        ({"HOME": "/"}, False),
        # Guard reads the profile's settings, so those below another home are unread.
        ({"HOME": HOME, "USERPROFILE": OTHER}, False),
        ({"HOME": HOME, "HOMEDRIVE": "D:", "HOMEPATH": "\\elsewhere"}, False),
        ({"USERPROFILE": HOME, "HOMEDRIVE": "D:", "HOMEPATH": "\\elsewhere"}, False),
    ],
)
def test_default_settings_count_only_below_the_home_guard_reads(
    tmp_path: Path, variables: dict[str, str], marked: bool
) -> None:
    context = _environment(tmp_path, {**variables, "APPDATA": ROAMING, "CARGO_HOME": CARGO})
    assert ("appdata_default" in context) is marked
    assert ("cargo_home_default" in context) is marked


def test_only_windows_ignores_the_letter_case_and_the_profile(tmp_path: Path) -> None:
    windows = _environment(tmp_path, {"Fixture_Name": "1", "USERPROFILE": HOME})
    assert "FIXTURE_NAME" in windows["environment_names"]
    assert "Fixture_Name" not in windows["environment_names"]
    elsewhere = _environment(tmp_path, {"Fixture_Name": "1", "USERPROFILE": HOME}, platform="linux")
    assert "Fixture_Name" in elsewhere["environment_names"]
    assert elsewhere["home"] is None

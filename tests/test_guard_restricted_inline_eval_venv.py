"""Virtual-environment inline evaluation through the real read-only boundary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import restricted_inline_eval as inline

pytestmark = [
    pytest.mark.usefixtures("native_context_digest"),
    pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="POSIX virtual environment launch"),
]


def _system_python() -> tuple[Path, str]:
    # Query only interpreter identity using a system installation, with site
    # packages disabled. No fixture code is executed here.
    candidates = (
        Path("/opt/homebrew/bin/python3"),
        Path("/usr/local/bin/python3"),
        Path("/usr/bin/python3"),
    )
    python = next((candidate for candidate in candidates if candidate.is_file()), None)
    if python is None:
        if os.environ.get("CI"):
            pytest.fail("system Python is required for the inline environment boundary")
        pytest.skip("system Python is unavailable")
    result = subprocess.run(
        [
            str(python),
            "-I",
            "-S",
            "-c",
            "import json, sys; print(json.dumps([sys.executable, '%d.%d' % sys.version_info[:2]]))",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    executable, version = json.loads(result.stdout)
    return Path(executable).resolve(strict=True), version


_PROGRAM = """import pathlib, subprocess, sys, tempfile
import project_only
assert project_only.VALUE == 'found'
workspace = pathlib.Path.cwd()
assert pathlib.Path(sys.prefix).resolve() == (workspace / '.venv').resolve()
assert pathlib.Path('source.txt').read_text() == 'original'
with tempfile.TemporaryDirectory() as directory:
    pathlib.Path(directory, 'result.txt').write_text('private result')
for operation in [
    lambda: pathlib.Path('.env').read_text(),
    lambda: pathlib.Path('source.txt').write_text('changed'),
    lambda: subprocess.run(['/bin/sh', '-c', 'echo unexpected'], check=True),
]:
    try:
        operation()
    except OSError:
        pass
    else:
        raise AssertionError('restricted capability unexpectedly succeeded')
print('venv-inline-boundary-verified')
"""


@pytest.mark.parametrize("name", ["python", "python3"])
def test_venv_inline_packages_and_system_isolation_under_actual_boundary(tmp_path, monkeypatch, capsys, name):
    if sys.platform == "linux" and shutil.which("bwrap") is None:
        pytest.skip("bubblewrap is not installed")
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.delenv("PYTHONHOME", raising=False)
    workspace = tmp_path.resolve()
    system, version = _system_python()
    venv = workspace / ".venv"
    packages = venv / "lib" / f"python{version}" / "site-packages"
    packages.mkdir(parents=True)
    (venv / "bin").mkdir()
    (venv / "bin" / "python").symlink_to(system)
    (venv / "bin" / "python3").symlink_to("python")
    (venv / "pyvenv.cfg").write_text(
        f"home = {system.parent}\ninclude-system-site-packages = false\n", encoding="utf-8"
    )
    (packages / "project_only.py").write_text("VALUE = 'found'\n", encoding="utf-8")
    (workspace / "pyproject.toml").write_text('[project]\nname="guard-venv-fixture"\nversion="0.0.0"\n')
    secret = workspace / ".env"
    secret.write_text("synthetic fixture only", encoding="utf-8")
    source = workspace / "source.txt"
    source.write_text("original", encoding="utf-8")

    plan = inline.prepare_restricted_inline_eval([f".venv/bin/{name}", "-c", _PROGRAM], workspace=workspace)
    assert Path(plan.command[0]) == venv / "bin" / name
    assert plan.executable == system
    assert {system, venv / "bin" / name} <= set(plan.allowed_executables)
    assert plan.profile_version == "python-eval-readonly-v1"
    assert inline.run_restricted_inline_eval(plan, timeout_seconds=20, authorize_capability=lambda argv: None) == 0
    assert "venv-inline-boundary-verified" in capsys.readouterr().out
    assert source.read_text(encoding="utf-8") == "original"
    assert secret.read_text(encoding="utf-8") == "synthetic fixture only"

    # The same real sandbox with the system interpreter must not see the venv's
    # sole package. A path-only assertion would not detect injected PYTHONPATH.
    system_plan = inline.prepare_restricted_inline_eval([str(system), "-c", "import project_only"], workspace=workspace)
    assert not Path(system_plan.command[0]).is_relative_to(workspace)
    assert (
        inline.run_restricted_inline_eval(system_plan, timeout_seconds=20, authorize_capability=lambda argv: None) != 0
    )
    assert "No module named 'project_only'" in capsys.readouterr().err

"""Reuse the search tool's package, never an altered or incomplete copy."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = "./.github/actions/setup-ripgrep"


def _tool(path: Path, body: str) -> None:
    path.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n")
    path.chmod(0o755)


def _install(tmp_path: Path, mode: str) -> tuple[subprocess.CompletedProcess[str], str, Path]:
    bash = shutil.which("bash")
    if os.name == "nt" or bash is None or shutil.which("sha256sum") is None:
        pytest.skip("exercises the Ubuntu Bash installer")
    cache = tmp_path / "cache"
    if mode != "miss":
        cache.mkdir()
        package = cache / "ripgrep.deb"
        package.write_bytes(b"package")
        (cache / "ripgrep.deb.sha256").write_text(hashlib.sha256(b"package").hexdigest() + "\n")
        if mode == "corrupt":
            package.write_bytes(b"changed")
        elif mode == "bad-manifest":
            (cache / "ripgrep.deb.sha256").write_text("../another-file\n")
        elif mode == "missing-manifest":
            (cache / "ripgrep.deb.sha256").unlink()
        elif mode == "missing-package":
            package.unlink()
        elif mode == "linked-package":
            package.rename(cache / "real")
            package.symlink_to(cache / "real")
    tools = tmp_path / "tools"
    tools.mkdir()
    log = tmp_path / "commands.log"
    _tool(tools / "sudo", 'printf "%s\\n" "$1 $2" >> "$COMMAND_LOG"')
    _tool(tools / "apt-get", '[[ "$1" == download ]]\nprintf package > ripgrep_14.1.0-1_amd64.deb')
    _tool(tools / "rg", "echo 'ripgrep 14.1.0'")
    result = subprocess.run(
        [bash, str(ROOT / "ci/containment/install-ripgrep.sh")],
        capture_output=True,
        text=True,
        timeout=10,
        env={
            **os.environ,
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "RIPGREP_PACKAGE_CACHE_DIR": str(cache),
            "RIPGREP_PACKAGE_CACHE_HIT": "" if mode == "miss" else "true",
            "COMMAND_LOG": str(log),
        },
    )
    return result, log.read_text() if log.exists() else "", cache


def test_a_saved_package_installs_without_refreshing_the_index(tmp_path: Path) -> None:
    result, commands, _ = _install(tmp_path, "hit")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ripgrep 14.1.0\n"
    assert commands == "dpkg --install\n"


def test_a_miss_downloads_through_apt_and_leaves_a_verifiable_copy(tmp_path: Path) -> None:
    result, commands, cache = _install(tmp_path, "miss")
    assert result.returncode == 0, result.stderr
    assert commands == "apt-get update\ndpkg --install\n"
    digest = hashlib.sha256((cache / "ripgrep.deb").read_bytes()).hexdigest()
    assert (cache / "ripgrep.deb.sha256").read_text() == digest + "\n"


@pytest.mark.parametrize("mode", ["corrupt", "bad-manifest", "missing-manifest", "missing-package", "linked-package"])
def test_an_altered_or_incomplete_saved_package_is_never_installed(tmp_path: Path, mode: str) -> None:
    result, commands, _ = _install(tmp_path, mode)
    assert result.returncode != 0
    assert commands == ""


def test_only_trusted_main_saves_the_package_and_every_search_job_uses_it() -> None:
    steps = yaml.safe_load((ROOT / ".github/actions/setup-ripgrep/action.yml").read_text())["runs"]["steps"]
    restore = next(step for step in steps if step.get("id") == "cache")
    assert "restore-keys" not in restore["with"]
    for field in ("runner.os", "runner.arch", "steps.platform.outputs.image", "install-ripgrep.sh"):
        assert field in restore["with"]["key"]
    assert "github.event_name == 'push' && github.ref == 'refs/heads/main'" in steps[-1]["if"]
    assert steps[-1]["with"]["key"] == "${{ steps.cache.outputs.cache-primary-key }}"
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    for job in ("native-gates", "gauntlet-scripted"):
        assert any(step.get("uses") == ACTION for step in jobs[job]["steps"])
    rust = yaml.safe_load((ROOT / ".github/actions/ci-job-rust-workspace/action.yml").read_text())
    assert any(step.get("uses") == ACTION for step in rust["runs"]["steps"])

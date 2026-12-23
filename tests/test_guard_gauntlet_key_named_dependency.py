"""The Gauntlet fixture for a git dependency whose module carries a key name."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from ci.gauntlet import cargo_package_fixtures as cargo


def test_other_cases_get_no_dependency(tmp_path: Path) -> None:
    cargo.add_key_named_git_dependency(tmp_path / "w", tmp_path / "h", {}, "omp-native-shell-cargo-manifest-queries")
    assert not any(tmp_path.iterdir())


def test_the_dependency_declares_a_key_named_module() -> None:
    files = cargo.KEY_NAMED_DEPENDENCY_FILES
    assert "mod private_key_info;" in files["src/lib.rs"]
    assert "src/private_key_info.rs" in files
    assert cargo.CARGO_KEY_NAMED_DEPENDENCY_CASE in cargo.RUSTUP_HOME_CASES


@pytest.mark.skipif(shutil.which("cargo") is None or shutil.which("git") is None, reason="needs cargo and git")
def test_the_checkout_sits_below_the_home_cargo_git_cache(tmp_path: Path) -> None:
    home, workspace = tmp_path / "home", tmp_path / "workspace"
    workspace.mkdir()
    environment = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
    environment.update(HOME=str(home), USERPROFILE=str(home), GIT_CONFIG_NOSYSTEM="1")
    case = cargo.CARGO_KEY_NAMED_DEPENDENCY_CASE
    cargo.add_rustup_home(home, case)
    if not (home / ".rustup").is_dir():
        pytest.skip("host has no default rustup toolchain")
    cargo.add_key_named_git_dependency(workspace, home, environment, case)
    assert (workspace / "Cargo.lock").is_file()
    assert list((home / ".cargo" / "git" / "checkouts").glob("keyfmt-*/*/src/private_key_info.rs"))

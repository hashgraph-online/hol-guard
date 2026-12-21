"""The fixture HOME carries the host's default rustup toolchain for the cargo cases."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ci.gauntlet.cargo_package_fixtures import (
    CARGO_FORMAT_CASE,
    CARGO_FORMAT_PRINT_CASE,
    CARGO_MANIFEST_CASE,
    CARGO_PACKAGE_FILES,
    add_cargo_package,
    add_rustup_home,
)

TOOLCHAIN = "1.88.0-aarch64-apple-darwin"


def _host(tmp_path: Path, settings: str) -> Path:
    host = tmp_path / "host-rustup"
    (host / "toolchains" / TOOLCHAIN / "bin").mkdir(parents=True)
    (host / "settings.toml").write_text(settings, encoding="utf-8")
    (host / "update-hashes").mkdir()
    return host


def test_cargo_case_gets_only_the_host_default_toolchain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    host = _host(
        tmp_path,
        f'version = "12"\ndefault_toolchain = "{TOOLCHAIN}"\n[overrides]\n"/elsewhere" = "nightly"\n',
    )
    monkeypatch.setenv("RUSTUP_HOME", str(host))
    home = tmp_path / "home"
    home.mkdir()

    add_rustup_home(home, CARGO_MANIFEST_CASE)

    rustup = home / ".rustup"
    assert rustup.is_dir() and not rustup.is_symlink()
    settings = (rustup / "settings.toml").read_text(encoding="utf-8")
    assert f'default_toolchain = "{TOOLCHAIN}"' in settings
    assert "overrides" not in settings
    linked = rustup / "toolchains" / TOOLCHAIN
    assert linked.is_symlink() and Path(os.readlink(linked)) == (host / "toolchains" / TOOLCHAIN).resolve()
    assert sorted(path.name for path in rustup.iterdir()) == ["settings.toml", "toolchains"]


@pytest.mark.parametrize(
    "settings",
    ["", 'default_toolchain = "stable-aarch64-apple-darwin"\n', 'default_toolchain = "../escape"\n', "not toml ["],
)
def test_no_usable_host_default_leaves_home_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: str
) -> None:
    monkeypatch.setenv("RUSTUP_HOME", str(_host(tmp_path, settings)))
    home = tmp_path / "home"
    home.mkdir()

    add_rustup_home(home, CARGO_MANIFEST_CASE)

    assert not (home / ".rustup").exists()


@pytest.mark.parametrize("scenario_id", [CARGO_FORMAT_CASE, CARGO_FORMAT_PRINT_CASE])
def test_rustfmt_case_gets_the_toolchain_and_a_formatted_entry_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario_id: str
) -> None:
    """The rustfmt case formats the package's entry point, which must already be formatted."""
    host = _host(tmp_path, f'default_toolchain = "{TOOLCHAIN}"\n')
    (host / "toolchains" / TOOLCHAIN / "bin" / "rustfmt").write_text("", encoding="utf-8")
    monkeypatch.setenv("RUSTUP_HOME", str(host))
    home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    home.mkdir()
    workspace.mkdir()

    add_rustup_home(home, scenario_id)
    add_cargo_package(workspace, scenario_id)

    assert (home / ".rustup" / "settings.toml").is_file()
    assert (workspace / "src" / "main.rs").read_text(encoding="utf-8") == CARGO_PACKAGE_FILES["src/main.rs"]


def test_rustfmt_case_refuses_a_toolchain_without_the_formatter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A toolchain without rustfmt would fail the case for a host reason, so setup stops."""
    monkeypatch.setenv("RUSTUP_HOME", str(_host(tmp_path, f'default_toolchain = "{TOOLCHAIN}"\n')))
    home = tmp_path / "home"
    home.mkdir()

    with pytest.raises(ValueError, match="no rustfmt component"):
        add_rustup_home(home, CARGO_FORMAT_CASE)

    assert not (home / ".rustup").exists()


def test_other_cases_get_no_rustup_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RUSTUP_HOME", str(_host(tmp_path, f'default_toolchain = "{TOOLCHAIN}"\n')))
    home = tmp_path / "home"
    home.mkdir()

    add_rustup_home(home, "omp-native-shell-cargo-dependency-resolve-protected")

    assert not (home / ".rustup").exists()

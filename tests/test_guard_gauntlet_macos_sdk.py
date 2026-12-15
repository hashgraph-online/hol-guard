"""The macOS SDK probe the qualification driver runs before anything links."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ci.gauntlet import macos_sdk
from ci.gauntlet.host_process import clean_environment


def _linker(working: set[str | None]):
    calls: list[str | None] = []

    def run(argv: list[str], *, env: dict[str, str], **_k: Any) -> SimpleNamespace:
        calls.append(env.get("SDKROOT"))
        return SimpleNamespace(returncode=0 if env.get("SDKROOT") in working else 1)

    return run, calls


def _sdk_dirs(tmp_path: Path, *names: str) -> tuple[Path, ...]:
    folder = tmp_path / "SDKs"
    folder.mkdir()
    for name in names:
        (folder / name).mkdir()
    return (folder,)


def test_an_sdk_the_linker_cannot_read_is_replaced_by_the_newest_that_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    dirs = _sdk_dirs(tmp_path, "MacOSX.sdk", "MacOSX15.1.sdk", "MacOSX26.5.sdk", "MacOSX27.2.sdk")
    good = str(dirs[0] / "MacOSX26.5.sdk")
    run, calls = _linker({good, str(dirs[0] / "MacOSX15.1.sdk")})
    env: dict[str, str] = {"PATH": "/usr/bin"}
    assert macos_sdk.ensure_linkable_macos_sdk(env, runner=run, dirs=dirs) == good
    assert env["SDKROOT"] == good
    # The default first, then newest to oldest; the unversioned alias is never chosen.
    assert calls == [None, str(dirs[0] / "MacOSX27.2.sdk"), good]


def test_a_working_default_sdk_or_a_caller_choice_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    dirs = _sdk_dirs(tmp_path, "MacOSX26.5.sdk")
    run, calls = _linker({None})
    env: dict[str, str] = {}
    assert macos_sdk.ensure_linkable_macos_sdk(env, runner=run, dirs=dirs) is None
    assert "SDKROOT" not in env and calls == [None]
    chosen = {"SDKROOT": "/chosen"}
    assert macos_sdk.ensure_linkable_macos_sdk(chosen, runner=run, dirs=dirs) is None
    assert chosen == {"SDKROOT": "/chosen"} and calls == [None]


def test_sdk_probe_is_macos_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    run, calls = _linker(set())
    assert macos_sdk.ensure_linkable_macos_sdk({}, runner=run, dirs=()) is None
    assert calls == []


def test_no_linkable_sdk_stops_before_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    dirs = _sdk_dirs(tmp_path, "MacOSX27.2.sdk")
    run, _calls = _linker(set())
    env: dict[str, str] = {}
    with pytest.raises(RuntimeError, match=r"MacOSX27\.2\.sdk"):
        macos_sdk.ensure_linkable_macos_sdk(env, runner=run, dirs=dirs)
    assert "SDKROOT" not in env


def test_cases_inherit_the_sdk_the_driver_chose(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cargo case must link against the SDK the wheel build used."""
    monkeypatch.setenv("SDKROOT", "/chosen/MacOSX26.5.sdk")
    environment = clean_environment(tmp_path / "home", tmp_path / "agent/pi", "canary")
    assert environment["SDKROOT"] == "/chosen/MacOSX26.5.sdk"
    monkeypatch.delenv("SDKROOT")
    assert "SDKROOT" not in clean_environment(tmp_path / "home", tmp_path / "agent/pi", "canary")


def test_a_compiler_that_cannot_start_is_reported_not_blamed_on_the_sdk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    dirs = _sdk_dirs(tmp_path, "MacOSX26.5.sdk")
    calls: list[str | None] = []

    def missing(argv: list[str], *, env: dict[str, str], **_k: Any) -> SimpleNamespace:
        calls.append(env.get("SDKROOT"))
        raise FileNotFoundError("cc")

    with pytest.raises(RuntimeError, match="compiler did not run"):
        macos_sdk.ensure_linkable_macos_sdk({}, runner=missing, dirs=dirs)
    assert calls == [None]

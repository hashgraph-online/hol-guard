"""``hol-guard repair`` clears a leftover script that shadows the app's command."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli import desktop_converge
from codex_plugin_scanner.guard.cli.desktop_converge import repair_terminal_command
from codex_plugin_scanner.guard.desktop_foreign_installs import DESKTOP_PATH_SHIM_MARKER
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.mdm import runtime_request

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX console scripts")


@pytest.fixture
def context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HarnessContext:
    home = tmp_path / "home"
    launcher = home / "app" / "current-hol-guard"
    launcher.parent.mkdir(parents=True)
    _ = launcher.write_text("#!/bin/sh\nexit 0\n")
    launcher.chmod(0o755)
    monkeypatch.setattr(desktop_converge, "durable_desktop_current_hol_guard", lambda _home: launcher)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("HOL_GUARD_DESKTOP", "1")
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    monkeypatch.setenv("PATH", str(bin_dir))
    return HarnessContext(home_dir=home, workspace_dir=tmp_path, guard_home=tmp_path / "guard-home")


def _pip_script(context: HarnessContext, *, probe_exit: int) -> Path:
    """A pip console script whose interpreter answers the package probe with ``probe_exit``."""

    python = context.home_dir / "python" / "bin" / "python3.12"
    python.parent.mkdir(parents=True)
    _ = python.write_text(f"#!/bin/sh\nexit {probe_exit}\n")
    python.chmod(0o755)
    script = context.home_dir / ".local" / "bin" / "hol-guard"
    _ = script.write_text(f"#!{python}\nimport sys\nfrom codex_plugin_scanner.cli import main\nsys.exit(main())\n")
    script.chmod(0o755)
    return script


def test_repair_replaces_a_script_whose_package_is_gone(context: HarnessContext) -> None:
    script = _pip_script(context, probe_exit=3)

    assert repair_terminal_command(context, dry_run=True)["changed"] is True
    assert DESKTOP_PATH_SHIM_MARKER not in script.read_text()

    assert repair_terminal_command(context, dry_run=False) == {"step": "terminal_command", "changed": True}
    assert DESKTOP_PATH_SHIM_MARKER in script.read_text()

    assert repair_terminal_command(context, dry_run=False) == {"step": "terminal_command", "changed": False}


@pytest.mark.parametrize("probe_exit", [4, 5])
def test_repair_keeps_and_names_a_separate_install(context: HarnessContext, probe_exit: int) -> None:
    script = _pip_script(context, probe_exit=probe_exit)
    before = script.read_text()

    for dry_run in (True, False):
        result = repair_terminal_command(context, dry_run=dry_run)
        assert result == {"step": "terminal_command", "changed": False, "other_cli": str(script)}
    assert script.read_text() == before


def test_repair_replaces_a_script_whose_python_was_removed(context: HarnessContext) -> None:
    script = _pip_script(context, probe_exit=4)
    (context.home_dir / "python" / "bin" / "python3.12").unlink()

    assert repair_terminal_command(context, dry_run=False)["changed"] is True
    assert DESKTOP_PATH_SHIM_MARKER in script.read_text()


def test_repair_replaces_a_dead_link_into_a_venv_that_still_exists(context: HarnessContext) -> None:
    venv = context.home_dir / ".local" / "pipx" / "venvs" / "hol-guard"
    venv.mkdir(parents=True)
    link = context.home_dir / ".local" / "bin" / "hol-guard"
    link.symlink_to(venv / "bin" / "hol-guard")

    assert repair_terminal_command(context, dry_run=False)["changed"] is True
    assert DESKTOP_PATH_SHIM_MARKER in link.read_text()
    assert venv.is_dir()


def test_dry_run_plans_a_missing_or_unrunnable_command(context: HarnessContext) -> None:
    command = context.home_dir / ".local" / "bin" / "hol-guard"
    assert repair_terminal_command(context, dry_run=True)["changed"] is True
    assert not command.exists()

    assert repair_terminal_command(context, dry_run=False)["changed"] is True
    command.chmod(0o644)
    assert repair_terminal_command(context, dry_run=True)["changed"] is True
    assert repair_terminal_command(context, dry_run=False) == {"step": "terminal_command", "changed": True}


def test_repair_never_shadows_a_separate_install_later_on_the_path(
    context: HarnessContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = context.home_dir / ".local" / "bin"
    other = context.home_dir / "tools" / "hol-guard"
    other.parent.mkdir()
    _ = other.write_text("#!/bin/sh\nexit 0\n")
    other.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{other.parent}")

    assert repair_terminal_command(context, dry_run=False)["other_cli"] == str(other)
    assert not (bin_dir / "hol-guard").exists()


def test_repair_says_when_the_command_is_off_the_path(context: HarnessContext, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(context.home_dir / "empty"))

    # The plan, the write and a later look all say the same thing.
    for dry_run, changed in ((True, True), (False, True), (True, False), (False, False)):
        result = repair_terminal_command(context, dry_run=dry_run)
        assert result["changed"] is changed
        assert result["off_path"] == str(context.home_dir / ".local" / "bin")


def test_dry_run_matches_the_repair_when_path_uses_a_linked_folder(
    context: HarnessContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _pip_script(context, probe_exit=3)
    linked = context.home_dir / "tools"
    linked.symlink_to(script.parent)
    monkeypatch.setenv("PATH", str(linked))

    expected = {"step": "terminal_command", "changed": True}
    assert repair_terminal_command(context, dry_run=True) == expected
    assert repair_terminal_command(context, dry_run=False) == expected
    assert DESKTOP_PATH_SHIM_MARKER in script.read_text()


def test_an_unreadable_launcher_folder_is_one_failed_step(
    context: HarnessContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_home: Path) -> Path | None:
        raise PermissionError("refused")

    monkeypatch.setattr(desktop_converge, "durable_desktop_current_hol_guard", refuse)

    assert repair_terminal_command(context, dry_run=False)["error_type"] == "PermissionError"


def test_repair_reports_checks_that_did_not_finish(context: HarnessContext, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _pip_script(context, probe_exit=9)
    before = script.read_text()
    assert "Could not check" in str(repair_terminal_command(context, dry_run=False)["error"])
    assert script.read_text() == before

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    assert "could not look" in str(repair_terminal_command(context, dry_run=False)["error"])


def test_only_the_desktop_core_repairs_the_terminal_command(
    context: HarnessContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _pip_script(context, probe_exit=3)
    monkeypatch.delenv("HOL_GUARD_DESKTOP")

    assert repair_terminal_command(context, dry_run=False) == {}
    assert DESKTOP_PATH_SHIM_MARKER not in script.read_text()


def test_an_empty_path_entry_is_the_current_folder(context: HarnessContext, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = context.home_dir / "project"
    folder.mkdir()
    command = folder / "hol-guard"
    _ = command.write_text("#!/bin/sh\nexit 0\n")
    command.chmod(0o755)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("PATH", f":{context.home_dir / '.local' / 'bin'}")

    found = repair_terminal_command(context, dry_run=False)["other_cli"]
    assert Path(str(found)).resolve() == command.resolve()

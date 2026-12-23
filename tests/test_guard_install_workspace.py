"""Tests for default install/uninstall workspace resolution."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import commands_support_workspace, update_commands
from codex_plugin_scanner.guard.cli.commands import (
    _resolve_default_install_workspace,
    _resolve_guard_workspace,
)
from codex_plugin_scanner.guard.config import resolve_guard_home
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.launcher import merge_guard_launcher_env
from codex_plugin_scanner.guard.models import HarnessDetection
from codex_plugin_scanner.guard.store import GuardStore
from tests.cursor_bridge_support import keyed_guard_home, live_cursor_daemon, run_cursor_hook
from tests.pi_extension_support import previous_managed_extension_source

PREVIOUS_OMP_BASE_SOURCE_SHA256 = "778b4830857695f9c9d1c5682f77e71c2d86baf3e0b2fb814ae7589f9f600eb2"


def _install_args(*, harness: str = "cursor", workspace: str | None = None) -> argparse.Namespace:
    return argparse.Namespace(
        workspace=workspace,
        guard_command="install",
        harness=harness,
        all=False,
    )


def test_workspace_detection_uses_selected_home_and_explicit_marker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cwd = tmp_path / "project"
    cwd.mkdir()
    selected_home = tmp_path / "selected-home"
    selected_home.mkdir()
    guard_home = tmp_path / "guard-home"
    seen: list[HarnessContext] = []

    def detect(_harness: str, context: HarnessContext) -> HarnessDetection:
        seen.append(context)
        return HarnessDetection(
            harness="codex",
            installed=True,
            command_available=False,
            config_paths=(str(cwd / ".codex" / "config.toml"),),
            artifacts=(),
        )

    monkeypatch.setattr(commands_support_workspace, "harness_detect", detect)
    monkeypatch.chdir(cwd)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)

    resolved = commands_support_workspace._resolve_default_install_workspace(
        _install_args(harness="codex"),
        guard_home=guard_home,
        home_dir=selected_home,
        home_override_explicit=True,
    )

    assert resolved == cwd.resolve()
    assert seen and seen[0].home_dir == selected_home.resolve()
    assert seen[0].home_override_explicit is True


@pytest.mark.parametrize("home_name", ["default-home", "foreign-home"])
def test_workspace_detection_rejects_config_paths_outside_current_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    home_name: str,
) -> None:
    cwd = tmp_path / "project"
    cwd.mkdir()
    candidate_home = tmp_path / home_name
    candidate_home.mkdir()
    guard_home = tmp_path / "guard-home"

    def detect(_harness: str, context: HarnessContext) -> HarnessDetection:
        return HarnessDetection(
            harness="codex",
            installed=True,
            command_available=False,
            config_paths=(str(context.home_dir / ".codex" / "config.toml"),),
            artifacts=(),
        )

    monkeypatch.setattr(commands_support_workspace, "harness_detect", detect)
    monkeypatch.chdir(cwd)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)

    resolved = commands_support_workspace._resolve_default_install_workspace(
        _install_args(harness="codex"),
        guard_home=guard_home,
        home_dir=candidate_home,
        home_override_explicit=home_name == "foreign-home",
    )

    assert resolved is None


def test_resolve_default_install_workspace_prefers_cwd_markers_over_git_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monorepo = tmp_path / "monorepo"
    monorepo.mkdir()
    package = monorepo / "hol-guard"
    package.mkdir()
    (package / "pyproject.toml").write_text("[project]\nname='hol-guard'\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=monorepo, check=True, capture_output=True)
    monkeypatch.chdir(package)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    guard_home = resolve_guard_home(None)
    resolved = _resolve_default_install_workspace(_install_args(), guard_home=guard_home)
    assert resolved == package.resolve()


def test_resolve_default_install_workspace_uses_git_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    nested = repo / "src" / "pkg"
    nested.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    monkeypatch.chdir(nested)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    guard_home = resolve_guard_home(None)
    resolved = _resolve_default_install_workspace(_install_args(), guard_home=guard_home)
    assert resolved == repo.resolve()


def test_resolve_default_install_workspace_uses_cursor_project_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "cursor-project"
    project.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CURSOR_PROJECT_DIR", str(project))
    guard_home = resolve_guard_home(None)
    resolved = _resolve_default_install_workspace(_install_args(), guard_home=guard_home)
    assert resolved == project.resolve()


def test_install_and_uninstall_omp_survive_unavailable_current_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home_dir = tmp_path / "home"
    home_dir.mkdir()

    def unavailable_cwd() -> Path:
        raise FileNotFoundError("current directory was removed")

    monkeypatch.setattr(Path, "cwd", staticmethod(unavailable_cwd))

    install_rc = main(["guard", "install", "omp", "--home", str(home_dir), "--json"])
    install_capture = capsys.readouterr()
    assert install_rc == 0, install_capture.err
    install_output = json.loads(install_capture.out)
    uninstall_rc = main(["guard", "uninstall", "omp", "--home", str(home_dir), "--json"])
    uninstall_capture = capsys.readouterr()
    assert uninstall_rc == 0, uninstall_capture.err
    uninstall_output = json.loads(uninstall_capture.out)

    assert install_output["managed_install"]["harness"] == "omp"
    assert install_output["managed_install"]["workspace"] is None
    assert uninstall_output["managed_install"]["harness"] == "omp"
    assert uninstall_output["managed_install"]["workspace"] is None


def test_install_omp_preserves_legacy_pi_record(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    store = GuardStore(home_dir)
    store.set_managed_install("pi", True, None, {"legacy_combined": True}, "2026-08-05T00:00:00Z")

    rc = main(["guard", "install", "omp", "--home", str(home_dir), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert output["managed_install"]["harness"] == "omp"
    assert store.get_managed_install("pi") == {
        "harness": "pi",
        "active": True,
        "workspace": None,
        "manifest": {"legacy_combined": True},
        "updated_at": "2026-08-05T00:00:00Z",
    }
    assert store.get_managed_install("omp") is not None


def test_previous_omp_source_matches_merge_base_snapshot() -> None:
    from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority

    guard_home = "/omp-snapshot/guard-home"
    home_dir = "/omp-snapshot/home"
    guard_args = ["hook", "--json", "--guard-home", guard_home, "--harness", "pi", "--home", home_dir]
    source = native_runner_authority(
        "pi_extension_render",
        {
            "variant": "previous",
            "harness": "pi",
            "display_name": "Pi",
            "guard_args": guard_args,
            "guard_home": guard_home,
            "home_dir": home_dir,
            "home_dir_is_default": False,
            "config_path": "/omp-snapshot/home/.omp/agent/settings.json",
            "compatibility_version": 2,
            "cli_command": "/snapshot/bin/hol-guard",
            "cli_args": guard_args,
            "cli_accepts_json_args": False,
            "recovery_command": "/snapshot/bin/hol-guard",
            "recovery_args": ["daemon", "recover", "--guard-home", guard_home, "--home", home_dir],
            "recovery_accepts_failure_kind": True,
            "taskkill_path": None,
        },
    )["source"]

    assert hashlib.sha256(source.encode()).hexdigest() == PREVIOUS_OMP_BASE_SOURCE_SHA256
    assert "chars += Array.from(text).length" in source


def test_update_does_not_migrate_modified_previous_omp_extension(tmp_path: Path) -> None:
    home_dir = tmp_path / "home"
    guard_home = tmp_path / "guard-home"
    context = HarnessContext(home_dir=home_dir, workspace_dir=None, guard_home=guard_home)
    store = GuardStore(guard_home)
    pi_extension_path = home_dir / ".pi" / "agent" / "extensions" / "hol-guard.ts"
    omp_settings_path = home_dir / ".omp" / "agent" / "settings.json"
    omp_extension_path = omp_settings_path.parent / "extensions" / "hol-guard.ts"
    omp_extension_path.parent.mkdir(parents=True)
    omp_extension_path.write_text(
        previous_managed_extension_source(
            guard_home=guard_home,
            home_dir=home_dir,
            settings_path=omp_settings_path,
            harness="pi",
        )
        + "\n// user edit\n",
        encoding="utf-8",
    )
    omp_settings_path.parent.mkdir(parents=True, exist_ok=True)
    omp_settings_path.write_text(json.dumps({"extensions": [str(omp_extension_path)]}), encoding="utf-8")
    store.set_managed_install("pi", True, None, {"config_path": str(pi_extension_path)}, "2026-08-05T00:00:00Z")

    update_commands._repair_supported_harnesses_in_process(
        context=context,
        store=store,
        workspace=None,
        now="2026-08-05T00:00:01Z",
        dry_run=False,
    )

    assert store.get_managed_install("omp") is None
    assert omp_extension_path.read_text(encoding="utf-8").endswith("\n// user edit\n")


def test_update_does_not_migrate_unverified_omp_extension(tmp_path: Path) -> None:
    home_dir = tmp_path / "home"
    guard_home = tmp_path / "guard-home"
    context = HarnessContext(home_dir=home_dir, workspace_dir=None, guard_home=guard_home)
    store = GuardStore(guard_home)
    pi_extension_path = home_dir / ".pi" / "agent" / "extensions" / "hol-guard.ts"
    omp_settings_path = home_dir / ".omp" / "agent" / "settings.json"
    omp_extension_path = omp_settings_path.parent / "extensions" / "hol-guard.ts"
    omp_extension_path.parent.mkdir(parents=True)
    omp_extension_path.write_text("export default 'user-managed';\n", encoding="utf-8")
    omp_settings_path.parent.mkdir(parents=True, exist_ok=True)
    omp_settings_path.write_text(json.dumps({"extensions": [str(omp_extension_path)]}), encoding="utf-8")
    store.set_managed_install("pi", True, None, {"config_path": str(pi_extension_path)}, "2026-08-05T00:00:00Z")

    update_commands._repair_supported_harnesses_in_process(
        context=context,
        store=store,
        workspace=None,
        now="2026-08-05T00:00:01Z",
        dry_run=False,
    )

    assert store.get_managed_install("omp") is None
    assert omp_extension_path.read_text(encoding="utf-8") == "export default 'user-managed';\n"


def test_launcher_drops_relative_pythonpath_when_current_directory_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    absolute_entry = tmp_path / "trusted"
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(("relative-package", str(absolute_entry))))

    def unavailable_cwd() -> Path:
        raise FileNotFoundError("current directory was removed")

    monkeypatch.setattr(Path, "cwd", staticmethod(unavailable_cwd))

    monkeypatch.delenv("HOL_GUARD_NATIVE", raising=False)
    monkeypatch.delenv("HOL_GUARD_NATIVE_BINARY", raising=False)
    monkeypatch.delenv("HOL_GUARD_NATIVE_DIAGNOSTIC", raising=False)
    monkeypatch.delenv("HOL_GUARD_TEST_MODE", raising=False)
    assert merge_guard_launcher_env() == {"PYTHONPATH": str(absolute_entry)}


@pytest.mark.parametrize("instruction", ["AGENTS.md", "CLAUDE.md"])
def test_grok_hook_check_does_not_bind_global_hooks_to_instructions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, instruction: str
) -> None:
    monkeypatch.delenv("GROK_HOME", raising=False)
    home = tmp_path / "home"
    (home / ".grok").mkdir(parents=True)
    (home / ".grok/config.toml").touch()
    project = tmp_path / "project"
    project.mkdir()
    (project / instruction).touch()
    monkeypatch.chdir(project)
    args = argparse.Namespace(guard_command="apps", apps_command="test", harness="grok", workspace=None)

    def resolve() -> Path | None:
        return _resolve_guard_workspace(
            args, guard_home=tmp_path / "guard-home", home_dir=home, home_override_explicit=True
        )

    assert resolve() is None
    args.workspace = str(project)
    assert resolve() == project.resolve()
    args.workspace = None
    (project / ".grok").mkdir()
    (project / ".grok/config.toml").touch()
    assert resolve() == project.resolve()
    monkeypatch.chdir(home)
    assert resolve() is None


@pytest.mark.skipif(os.name == "nt", reason="requires directory symlinks")
def test_grok_workspace_accepts_only_in_project_config_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROK_HOME", raising=False)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    args = argparse.Namespace(guard_command="apps", apps_command="test", harness="grok", workspace=None)
    link = project / ".grok"
    for target in (project / "settings", tmp_path / "external"):
        target.mkdir()
        link.symlink_to(target, target_is_directory=True)
        (target / "instructions.md").touch()
        for filename in ("AGENTS.md", "CLAUDE.md"):
            instruction = project / filename
            instruction.symlink_to(target / "instructions.md")
            actual = _resolve_guard_workspace(args, guard_home=tmp_path / "guard-home", home_dir=tmp_path / "home")
            assert actual is None
            instruction.unlink()
        (target / "config.toml").touch()
        actual = _resolve_guard_workspace(args, guard_home=tmp_path / "guard-home", home_dir=tmp_path / "home")
        assert actual == (project.resolve() if target.parent == project else None)
        link.unlink()
    instruction = project / "AGENTS.md"
    instruction.touch()
    link.symlink_to(instruction)
    assert _resolve_guard_workspace(args, guard_home=tmp_path / "guard-home", home_dir=tmp_path / "home") is None


def test_resolve_guard_workspace_explicit_flag_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    other = tmp_path / "other"
    repo.mkdir()
    other.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    monkeypatch.chdir(repo)
    guard_home = resolve_guard_home(None)
    args = _install_args(workspace=str(other))
    assert _resolve_guard_workspace(args, guard_home=guard_home) == other.resolve()


def test_install_cursor_writes_global_hooks_not_project_hooks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    home_dir = tmp_path / "home"
    repo.mkdir()
    home_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)

    rc = main(
        [
            "guard",
            "install",
            "cursor",
            "--home",
            str(home_dir),
            "--json",
        ]
    )
    output = json.loads(capsys.readouterr().out)

    assert rc == 0
    hooks_path = home_dir / ".cursor" / "hooks.json"
    assert hooks_path.is_file()
    assert not (repo / ".cursor" / "hooks.json").exists()
    managed_install = output["managed_install"]
    assert managed_install["harness"] == "cursor"
    assert Path(str(managed_install["workspace"])).resolve() == repo.resolve()
    editor_manifest = managed_install["manifest"]["editor"]
    assert Path(str(editor_manifest["managed_hooks_path"])).resolve() == hooks_path.resolve()


def test_resolve_default_install_workspace_ignores_global_cursor_dir_in_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """~/.cursor is global Cursor state, not proof that $HOME is a project root."""

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / ".cursor").mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.chdir(fake_home)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    guard_home = resolve_guard_home(None)
    resolved = _resolve_default_install_workspace(_install_args(), guard_home=guard_home)
    assert resolved is None


def test_resolve_default_install_workspace_ignores_cursor_dir_without_git(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "not-a-repo"
    project.mkdir()
    (project / ".cursor").mkdir()
    monkeypatch.chdir(project)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    guard_home = resolve_guard_home(None)
    resolved = _resolve_default_install_workspace(_install_args(), guard_home=guard_home)
    assert resolved is None


def test_install_cursor_hook_script_allows_benign_shell_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    native_hook_force: Path,
) -> None:
    repo = tmp_path / "repo"
    home_dir = tmp_path / "home"
    repo.mkdir()
    home_dir.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    # Guard state follows the home this install writes into. Without the
    # override the hook, the daemon it asks and every other worker in the
    # run share the account's own Guard home, where one worker's resident
    # answers another worker's hook.
    monkeypatch.setenv("HOME", str(home_dir))

    # Cursor runs the client behind the native bridge, which answers from a
    # live resident when one is serving and from the daemon when none is. A
    # resident serves only a Guard home whose policy verifier key exists, so
    # key this one before anything can spawn a resident against it; without
    # the key the resident comes up, refuses the hook, and the bridge fails
    # closed on a command the harness really allows.
    with keyed_guard_home(resolve_guard_home(str(home_dir))) as guard_home:
        rc = main(
            [
                "guard",
                "install",
                "cursor",
                "--home",
                str(home_dir),
                "--json",
            ]
        )
        assert rc == 0
        hook_script = home_dir / ".cursor" / "hooks" / "hol-guard-cursor-hook.py"
        assert hook_script.is_file()
        payload = {"hook_event_name": "beforeShellExecution", "command": "echo guard-e2e"}
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        with live_cursor_daemon(guard_home):
            completed = run_cursor_hook(native_hook_force, hook_script, payload, env=env, cwd=repo)
    # A refused hook and a hook the bridge denied both exit 2, and only the
    # answer on stdout tells them apart, so report both streams.
    detail = f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
    assert completed.returncode == 0, detail
    response = json.loads(completed.stdout)
    assert response.get("permission") == "allow", detail

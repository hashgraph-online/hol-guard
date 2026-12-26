"""Install and execute a real launcher with current and legacy environments."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import TypedDict, cast

import pytest

from codex_plugin_scanner.cli import main

from .test_guard_product_flow import _build_guard_fixture, _write_text


class _Manifest(TypedDict):
    shim_path: str


class _ManagedInstall(TypedDict):
    manifest: _Manifest


class _InstallOutput(TypedDict):
    managed_install: _ManagedInstall


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.skipif(os.name == "nt", reason="Executes the generated POSIX launcher")
@pytest.mark.parametrize("native_environment", [True, False], ids=["current", "legacy"])
def test_guard_shim_keeps_pythonpath_for_source_checkout_launches(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    native_environment: bool,
) -> None:
    home_dir = tmp_path / "home"
    workspace_dir = tmp_path / "workspace"
    fake_bin = tmp_path / "fake-bin"
    fake_codex = fake_bin / "codex"
    args_file = tmp_path / "codex-args.txt"
    env_file = tmp_path / "codex-env.txt"
    source_root = Path(__file__).resolve().parents[1] / "src"
    runtime_pythonpath = tmp_path / "runtime-modules"
    _build_guard_fixture(home_dir, workspace_dir)
    _write_text(home_dir / "config.toml", 'changed_hash_action = "allow"\n')
    _write_text(
        fake_codex,
        "\n".join(
            (
                "#!/bin/sh",
                f'printf "%s\\n" "$@" > "{args_file}"',
                f'printf "%s" "$PYTHONPATH" > "{env_file}"',
                "exit 0",
                "",
            )
        ),
    )
    fake_bin.mkdir(parents=True, exist_ok=True)
    fake_codex.chmod(fake_codex.stat().st_mode | 0o755)
    # A relative import directory can point through a long ordinary chain.
    # Python resolves it even when the chain exceeds the OS per-lookup limit.
    for index in reversed(range(80)):
        target = source_root if index == 79 else Path(f"source-link-{index + 1}")
        (tmp_path / f"source-link-{index}").symlink_to(target, target_is_directory=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "PYTHONPATH",
        os.pathsep.join(("source-link-0", "./source-link-0", "source-link-0/../src")),
    )
    from codex_plugin_scanner.guard import launcher, shims

    if native_environment:

        def legacy_is_unexpected() -> dict[str, str]:
            pytest.fail("The matching runtime must build the installed launcher environment.")

        monkeypatch.setattr(launcher, "merge_guard_launcher_env", legacy_is_unexpected)
    else:
        encode_environment = shims._shim_environment_wire
        monkeypatch.setattr(shims, "_shim_environment_wire", lambda _features: encode_environment(()))
    assert (
        main(
            [
                "guard",
                "install",
                "codex",
                "--home",
                str(home_dir),
                "--workspace",
                str(workspace_dir),
                "--json",
            ]
        )
        == 0
    )
    install_output = cast("_InstallOutput", json.loads(capsys.readouterr().out))
    shim_path = Path(install_output["managed_install"]["manifest"]["shim_path"])
    try:
        result = subprocess.run(
            [str(shim_path), "--help"],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "HOME": str(home_dir),
                "PYTHONPATH": str(runtime_pythonpath),
                "HOL_GUARD_NATIVE": "force",
                "HOL_GUARD_NATIVE_BINARY": os.environ["HOL_GUARD_NATIVE_BINARY"],
            },
            check=False,
            timeout=15,
        )
    except subprocess.TimeoutExpired as exc:
        pytest.fail(
            f"guard-codex --help timed out after 15 seconds\nstdout:\n{exc.stdout or ''}\nstderr:\n{exc.stderr or ''}"
        )

    assert result.returncode == 0, (
        f"guard-codex --help exited with {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert args_file.read_text(encoding="utf-8").strip() == "--help"
    assert env_file.read_text(encoding="utf-8") == os.pathsep.join((str(runtime_pythonpath), str(source_root)))


@pytest.mark.usefixtures("native_hook_force")
def test_native_shim_owner_refuses_conflicting_wire_without_publishing(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.harness_context import HarnessContext
    from codex_plugin_scanner.guard.native_harness_client import ask
    from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityRefusalError
    from codex_plugin_scanner.guard.shims import shim_interpreter

    home = tmp_path / "home"
    guard_home = tmp_path / "guard"
    home.mkdir()
    guard_home.mkdir()
    context = HarnessContext(home_dir=home, workspace_dir=None, guard_home=guard_home)
    interpreter = shim_interpreter()
    assert interpreter["launcher_environment"] == "context.v1"
    plan = ask("prepare_guard_shim", context, harness="codex", interpreter=interpreter)
    assert len(plan["files"]) == 2
    interpreter["launcher_env"] = []
    with pytest.raises(NativeRunnerAuthorityRefusalError, match="native_runner_authority_invalid"):
        ask("apply_guard_shims", context, shims=[{"harness": "codex"}], interpreter=interpreter)
    assert not (guard_home / "bin").exists()

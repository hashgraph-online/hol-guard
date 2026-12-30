"""The Python ``*-mcp-proxy`` commands only start the native MCP relay."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.cli import _build_parser, main
from codex_plugin_scanner.guard import native_command_control_binding, native_runtime
from codex_plugin_scanner.guard.cli import commands_dispatch_proxy as dispatch
from codex_plugin_scanner.guard.cli import commands_mcp_relay_launch as launch
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_runtime import (
    NativeRuntimeCapabilities,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
)
from codex_plugin_scanner.guard.store import GuardStore


def _options(**fields: object) -> argparse.Namespace:
    defaults: dict[str, object] = {
        "home": "/home/agent",
        "workspace": "/work/space",
        "server_name": "docs",
        "source_scope": "project",
        "config_path": "/work/space/.codex/config.toml",
        "transport": "stdio",
    }
    return argparse.Namespace(**{**defaults, **fields})


def test_the_relay_argv_keeps_every_value_bound_to_its_flag() -> None:
    guard_home = Path("/guard/home")
    argv = launch.relay_argv(
        "codex-mcp-proxy",
        _options(),
        guard_home=guard_home,
        server_command="node",
        server_args=["--inspect", "server.js"],
        server_id="mcp_server:codex:project:docs:1",
        server_env_keys=("API_REGION",),
    )

    assert argv == [
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "codex-mcp-proxy",
        f"--guard-home={guard_home}",
        "--home=/home/agent",
        "--workspace=/work/space",
        "--server-name=docs",
        "--server-id=mcp_server:codex:project:docs:1",
        "--source-scope=project",
        "--config-path=/work/space/.codex/config.toml",
        "--transport=stdio",
        "--command=node",
        "--arg=--inspect",
        "--arg=server.js",
        "--server-env-key=API_REGION",
    ]


def test_an_unset_optional_flag_is_left_out() -> None:
    argv = launch.relay_argv(
        "cursor-mcp-proxy",
        _options(home=None, workspace=None),
        guard_home=Path("/guard/home"),
        server_command="node",
        server_args=[],
        server_id=None,
        server_env_keys=(),
    )

    assert not [item for item in argv if item.startswith(("--home", "--workspace", "--server-id", "--arg"))]


def test_without_a_relaying_runtime_the_command_refuses_and_names_the_repair(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(launch, "persistent_executable", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(launch, "_previous_stable_relay_executable", lambda *_args: None)

    def no_exec(*_args: object) -> None:
        pytest.fail("nothing may start without the relay")

    monkeypatch.setattr(launch.os, "execv", no_exec)
    monkeypatch.setattr(launch.subprocess, "call", no_exec)

    assert launch.run_relay(["-m", "codex_plugin_scanner.cli"], guard_home=Path("/guard/home")) == 1
    assert "hol-guard repair" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("mode", "override", "launches"),
    [
        ("force", "unusable-runtime", False),
        ("force", "bundled-runtime", True),
        # An update can remove the file an old setting names.
        ("force", "removed-runtime", True),
        ("auto", "unusable-runtime", True),
        ("auto", "~no-such-account/runtime", True),
    ],
)
def test_another_runtime_does_not_stand_in_for_the_forced_one(
    mode: str, override: str, launches: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("unusable-runtime", "bundled-runtime"):
        (tmp_path / name).touch()
    selected = (tmp_path / "bundled-runtime").resolve()
    status = SimpleNamespace(
        mode=mode,
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=selected),
        capabilities=SimpleNamespace(features=(launch.RELAY_FEATURE,), runtime_version="0.0.0"),
    )
    asked: list[object] = []

    def selection(**_kwargs: object) -> SimpleNamespace:
        asked.append(status)
        return status

    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", override if override.startswith("~") else str(tmp_path / override))
    monkeypatch.setattr(native_runtime, "native_runtime_status", selection)
    monkeypatch.setattr(launch, "_previous_stable_relay_executable", lambda *_args: None)
    launched: list[list[str]] = []
    monkeypatch.setattr(launch, "os", SimpleNamespace(name="posix", execv=lambda _, argv: launched.append(argv)))

    assert launch.run_relay([], guard_home=Path("/synthetic/guard-home")) == 1
    assert [argv[0] for argv in launched] == ([str(selected)] if launches else [])
    # The runtime that is checked is the one that was selected.
    assert len(asked) == 1


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_a_runtime_that_cannot_start_names_the_repair(
    platform: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(launch, "persistent_executable", lambda *_args, **_kwargs: Path("/opt/guard/hol-guard-runtime"))

    def missing(*_args: object) -> None:
        raise FileNotFoundError("hol-guard-runtime")

    monkeypatch.setattr(launch, "os", SimpleNamespace(name=platform, execv=missing))
    monkeypatch.setattr(launch.subprocess, "call", missing)

    assert launch.run_relay(["-m", "codex_plugin_scanner.cli"], guard_home=Path("/guard/home")) == 1
    assert "hol-guard repair" in capsys.readouterr().err


def test_the_command_hands_its_argv_to_the_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = Path("/opt/guard/hol-guard-runtime")
    asked: list[str] = []
    launched: list[list[str]] = []

    def executable(feature: str, **_kwargs: object) -> Path:
        asked.append(feature)
        return runtime

    def exec_relay(path: str, argv: list[str]) -> None:
        assert path == str(runtime)
        launched.append(argv)

    monkeypatch.setattr(launch, "persistent_executable", executable)
    monkeypatch.setattr(launch, "os", SimpleNamespace(name="posix", execv=exec_relay))

    launch.run_relay(["-m", "codex_plugin_scanner.cli", "guard"], guard_home=Path("/guard/home"))

    assert asked == [launch.RELAY_FEATURE]
    assert launched == [[str(runtime), "mcp-relay", sys.executable, "-m", "codex_plugin_scanner.cli", "guard"]]


@pytest.mark.parametrize(
    ("proxy", "command"),
    [
        ("codex-mcp-proxy", dispatch._run_guard_codex_mcp_proxy_command),
        ("cursor-mcp-proxy", dispatch._run_guard_cursor_mcp_proxy_command),
        ("cline-mcp-proxy", dispatch._run_guard_cline_mcp_proxy_command),
        ("opencode-mcp-proxy", dispatch._run_guard_opencode_mcp_proxy_command),
        ("copilot-mcp-proxy", dispatch._run_guard_copilot_mcp_proxy_command),
    ],
)
def test_each_proxy_command_relays_its_server(
    proxy: str, command: Callable[..., int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    relayed: list[list[str]] = []
    guard_home = tmp_path / "guard-home"

    def run_relay(argv: list[str], *, guard_home: Path) -> int:
        relayed.append(argv)
        return 0

    monkeypatch.setattr(launch, "run_relay", run_relay)
    args = _build_parser("codex-plugin-scanner", program_mode="combined").parse_args(
        [
            "guard",
            proxy,
            "--guard-home",
            str(guard_home),
            "--server-name",
            "docs",
            "--config-path",
            str(tmp_path / "config.toml"),
            "--command",
            "node",
            "--arg=--inspect",
        ]
    )
    context = HarnessContext(home_dir=tmp_path / "home", workspace_dir=None, guard_home=guard_home)

    assert command(args, context=context) == 0
    assert len(relayed) == 1
    argv = relayed[0]
    assert argv[:5] == ["-m", "codex_plugin_scanner.cli", "guard", proxy, f"--guard-home={guard_home}"]
    assert "--server-name=docs" in argv
    assert argv[-2:] == ["--command=node", "--arg=--inspect"]


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("codex-mcp-proxy", "codex-mcp-proxy"),
        ("cursor-mcp-proxy", "cursor-mcp-proxy"),
        ("cline-mcp-proxy", "cline-mcp-proxy"),
        ("mcp-proxy", "cline-mcp-proxy"),
        ("opencode-mcp-proxy", "opencode-mcp-proxy"),
        ("copilot-mcp-proxy", "copilot-mcp-proxy"),
    ],
)
def test_launch_only_relay_routes_do_not_open_the_store_before_runtime_admission(
    command: str,
    expected: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home, guard, workspace = tmp_path / "home", tmp_path / "guard", tmp_path / "workspace"
    for path in (home, guard, workspace):
        path.mkdir()

    def forbidden_store(*_args: object, **_kwargs: object) -> None:
        pytest.fail("relay launcher tried to construct or migrate a Python Guard store")

    launched = []

    def refused(argv: list[str], *, guard_home: Path) -> int:
        launched.append((argv, guard_home))
        return 1

    monkeypatch.setattr(GuardStore, "__init__", forbidden_store)
    monkeypatch.setattr(launch, "run_relay", refused)
    assert (
        main(
            [
                "guard",
                command,
                "--home",
                str(home),
                "--guard-home",
                str(guard),
                "--workspace",
                str(workspace),
                "--server-name",
                "fixture",
                "--config-path",
                str(home / "config.toml"),
                "--command",
                "synthetic",
            ]
        )
        == 1
    )
    assert len(launched) == 1
    assert launched[0][0][:4] == ["-m", "codex_plugin_scanner.cli", "guard", expected]
    assert launched[0][1] == guard.resolve()
    assert not list(guard.iterdir())


@pytest.mark.parametrize(
    ("target", "capability_target", "platform_tag"),
    [
        ("x86_64-unknown-linux-musl", "x86_64-linux", "manylinux_2_17_x86_64"),
        ("aarch64-unknown-linux-musl", "aarch64-linux", "manylinux_2_17_aarch64"),
        ("x86_64-apple-darwin", "x86_64-macos", "macosx_13_0_x86_64"),
        ("aarch64-apple-darwin", "aarch64-macos", "macosx_11_0_arm64"),
        ("x86_64-pc-windows-msvc", "x86_64-windows", "win_amd64"),
        ("aarch64-pc-windows-msvc", "aarch64-windows", "win_arm64"),
    ],
)
@pytest.mark.parametrize(
    "defect",
    [
        None,
        "absent",
        "old-source",
        "size",
        "digest",
        "rule",
        "build",
        "version",
        "feature",
        "target",
        "wrong-target",
        "platform-tag",
        "capability-target",
        "protocol",
        "mode",
        "program",
        "catalog",
        "trust",
        "missing-program",
        "metadata-unavailable",
    ],
)
def test_a_previous_no_handoff_relay_requires_its_verified_release_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    defect: str | None,
    target: str,
    capability_target: str,
    platform_tag: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    binary = tmp_path / "hol-guard-runtime"
    binary.write_bytes(b"synthetic runtime identity")
    binary.chmod(0o700)
    metadata = binary.stat()
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    identity = NativeRuntimeIdentity(binary, metadata.st_size, metadata.st_mtime_ns, sha)
    # The version and source are the actual preceding released stable pair.
    source = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
    old_source = "dce81d85485dbc0bb1d88847ffeb0f66db1436b2"
    version = "3.62.0"
    rule = "a" * 64
    wrong_target = (
        "x86_64-unknown-linux-musl" if target != "x86_64-unknown-linux-musl" else "aarch64-unknown-linux-musl"
    )
    wrong_platform = "win_amd64" if platform_tag != "win_amd64" else "manylinux_2_17_x86_64"
    if defect == "target":
        manifest_target = "x86_64-unknown-linux-gnu"
    elif defect == "wrong-target":
        manifest_target = wrong_target
    else:
        manifest_target = target
    manifest = {
        "schema": "hol-guard-native-runtime.v1",
        "protocol_version": 1,
        "package_version": version,
        "target": manifest_target,
        "platform_tag": wrong_platform if defect == "platform-tag" else platform_tag,
        "source_sha": old_source if defect == "old-source" else source,
        "rule_digest": "b" * 64 if defect == "rule" else rule,
        "runtime_size": metadata.st_size + int(defect == "size"),
        "runtime_sha256": "c" * 64 if defect == "digest" else sha,
    }
    if defect != "absent":
        path = tmp_path / "runtime-manifest.json"
        path.write_text(json.dumps(manifest))
        path.chmod(0o600)
    wrong_capability = "x86_64-linux" if capability_target != "x86_64-linux" else "aarch64-linux"
    caps = NativeRuntimeCapabilities(
        protocol_version=2 if defect == "protocol" else 1,
        runtime_version="3.61.0" if defect == "version" else version,
        rule_digest=rule,
        build_sha=old_source if defect in {"old-source", "build"} else source,
        target=wrong_capability if defect == "capability-target" else capability_target,
        features=() if defect == "feature" else ("mcp-stdio-relay-v1",),
        program_digest="" if defect == "missing-program" else "f" * 64 if defect == "program" else "d" * 64,
        catalog_digest="f" * 64 if defect == "catalog" else "e" * 64,
        trust_digest="f" * 64 if defect == "trust" else "b" * 64,
    )

    def installed_metadata() -> native_command_control_binding.NativeCommandProgramMetadata:
        if defect == "metadata-unavailable":
            raise native_command_control_binding.NativePolicySnapshotError(
                "native_command_program_artifact_unavailable"
            )
        return native_command_control_binding.NativeCommandProgramMetadata("d" * 64, "e" * 64, "b" * 64)

    monkeypatch.setattr(native_command_control_binding, "load_native_command_program_metadata", installed_metadata)
    status = NativeRuntimeStatus("auto" if defect == "mode" else "force", True, True, "native_ready", identity, caps)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    monkeypatch.setattr(launch, "persistent_executable", lambda *_args, **_kwargs: None)
    launched: list[list[str]] = []
    monkeypatch.setattr(launch, "os", SimpleNamespace(name="posix", execv=lambda _, argv: launched.append(argv)))
    result = launch.run_relay(["-m", "codex_plugin_scanner.cli", "guard"], guard_home=tmp_path)
    if defect is None:
        assert launched == [[str(binary), "mcp-relay", sys.executable, "-m", "codex_plugin_scanner.cli", "guard"]]
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        child = Mock(return_value=7)
        monkeypatch.setattr(launch.subprocess, "call", child)
        assert launch.run_relay(["-m", "codex_plugin_scanner.cli", "guard"], guard_home=tmp_path) == 7
        child.assert_called_once_with(launched[0])
        assert len(launched) == 1
    else:
        assert result == 1 and launched == []
        error = capsys.readouterr().err
        assert "hol-guard repair" in error
        if defect in {"program", "catalog", "trust", "missing-program", "metadata-unavailable"}:
            assert "does not match the installed command-policy catalog" in error
            assert "HOL_GUARD_NATIVE_BINARY" in error

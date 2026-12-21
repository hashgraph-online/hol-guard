"""Installed-wheel proof that retired Python MCP drivers cannot become a relay fallback."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.cli import commands_mcp_relay_launch as launch
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore
from tests import benign_fp_gate_mcp as mcp_gate
from tests.benign_fp_gate_mcp_drain import evidence_drained
from tests.test_guard_benign_false_positive_gate import gate_environment  # noqa: F401

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]

_RETIRED = (
    "mcp_tool_calls",
    "mcp_tool_call_evaluation",
    "mcp_tool_call_evidence",
    "native_mcp_tool_policy",
    "native_mcp_extension_input",
    "native_mcp_tool_call_identity",
)
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_PRE_RELAY_SOURCE = "dce81d85485dbc0bb1d88847ffeb0f66db1436b2"


def _assert_installed_wheel() -> dict:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        members = set(archive.namelist())
        assert all(f"codex_plugin_scanner/guard/{name}.py" not in members for name in _RETIRED)
        assert not any(name.startswith("tests/legacy_mcp_driver/") for name in members)
        for name in ("guard/cli/commands_mcp_relay_launch.py", "guard/cli/_commands_shared.py"):
            assert (package / name).read_bytes() == archive.read("codex_plugin_scanner/" + name)
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    for name in _RETIRED:
        assert importlib.util.find_spec(f"codex_plugin_scanner.guard.{name}") is None
    return manifest


@dataclass(frozen=True)
class _InstalledMcpPaths:
    home: Path
    worktree: Path
    guard_home: Path


@pytest.fixture
def installed_mcp_environment(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[mcp_gate.McpFixture, HookWorker]]:
    # Preserve the existing full command-gate proof on Linux/macOS. Windows
    # needs only this local MCP fixture, not the unrelated Unix symlink trees.
    if sys.platform != "win32":
        yield request.getfixturevalue("gate_environment")
        return
    root = tmp_path.resolve()
    fixture = _InstalledMcpPaths(root / "home", root / "workspace", root / "guard")
    for path in (fixture.home, fixture.worktree, fixture.guard_home):
        path.mkdir()
    for key, value in (
        ("HOME", fixture.home),
        ("USERPROFILE", fixture.home),
        ("APPDATA", fixture.home / "AppData" / "Roaming"),
        ("LOCALAPPDATA", fixture.home / "AppData" / "Local"),
        ("XDG_CONFIG_HOME", fixture.home / ".config"),
    ):
        value.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(key, str(value))
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    mcp_gate.write_server(fixture.home)
    config = fixture.home / ".codex" / "config.toml"
    config.parent.mkdir()
    sections = []
    for server in mcp_gate.SERVERS:
        command, *args = mcp_gate.server_command(fixture.home, server)
        sections.append(f"[mcp_servers.{server}]\ncommand = {json.dumps(command)}\nargs = {json.dumps(args)}\n")
    config.write_text("\n".join(sections), encoding="utf-8")
    # Bind an actual local Git workspace, not a fabricated workspace identity.
    git_env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    (fixture.worktree / "README.md").write_text("Synthetic MCP install proof\n", encoding="utf-8")
    for args in (
        ["init", "--quiet", "--initial-branch=main"],
        ["add", "README.md"],
        [
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "fixture",
        ],
    ):
        subprocess.run(["git", *args], cwd=fixture.worktree, env=git_env, check=True, capture_output=True, timeout=20)
    worker = HookWorker(store=GuardStore(fixture.guard_home), workspace=fixture.worktree)
    try:
        yield fixture, worker
    finally:
        worker.close()


def test_installed_mcp_relay_uses_real_native_decisions(
    installed_mcp_environment: tuple[mcp_gate.McpFixture, HookWorker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Current or prior released native runtime: allow, review and setup all through the installed CLI."""
    manifest = _assert_installed_wheel()
    fixture, worker = installed_mcp_environment
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    if kind == "current":
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert launch.RELAY_FEATURE in status.capabilities.features
    else:
        assert kind == "previous" and status.capabilities.build_sha == _PREVIOUS_SOURCE
        previous, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert previous is not None and previous.source_sha == _PREVIOUS_SOURCE
        expected = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (previous.target, previous.platform_tag, status.capabilities.target) == expected[sys.platform]
        assert launch._previous_stable_relay_executable(fixture.guard_home) == status.identity.path
    original = mcp_gate._relay_command

    def installed_proxy(case: mcp_gate.McpCase, given_fixture: mcp_gate.McpFixture) -> list[str]:
        native = original(case, given_fixture)
        assert native[1] == "mcp-relay" and native[3:6] == ["-m", "codex_plugin_scanner.cli", "guard"]
        # The installed Python CLI must choose the validated native relay; the
        # underlying synthetic server, authorization, evidence and judge are unchanged.
        return [sys.executable, "-I", *native[3:]]

    monkeypatch.setattr(mcp_gate, "_relay_command", installed_proxy)
    cases = (
        mcp_gate.McpCase("installed-ready-lookup", "echo-ready", "lookup", {"query": "status"}, "allow"),
        mcp_gate.McpCase("installed-ready-summarize", "echo-ready", "summarize", {"query": "status"}, "review"),
        mcp_gate.McpCase("installed-unknown-lookup", "echo-mcp", "lookup", {"query": "status"}, "setup"),
    )
    with mcp_gate.review_posture(worker), evidence_drained(worker):
        for case in cases:
            response, rows, identity = mcp_gate.replay(case, fixture, worker)
            failure = mcp_gate.mcp_failure(case, response, rows, identity)
            assert failure is None, (case.case_id, failure)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object watchdog proof")
def test_windows_installed_mcp_session_watchdog_retires_child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_guard_gauntlet_windows_job import _exits_soon

    marker = tmp_path / "child.pid"
    child = "import os,time; from pathlib import Path; Path('child.pid').write_text(str(os.getpid())); time.sleep(60)"
    parent = (
        "import subprocess,sys,time; from pathlib import Path; "
        f"subprocess.Popen([sys.executable, '-I', '-c', {child!r}]); "
        "\nwhile not Path('child.pid').exists(): time.sleep(0.01)\ntime.sleep(60)"
    )
    monkeypatch.setattr(mcp_gate, "_SESSION_SECONDS", 5.0)
    paths = _InstalledMcpPaths(tmp_path, tmp_path, tmp_path)
    with pytest.raises(TimeoutError, match="MCP relay session"):
        mcp_gate._session([sys.executable, "-I", "-c", parent], paths, [{"id": 1}])
    assert marker.is_file()
    assert _exits_soon(int(marker.read_text()))


def test_installed_old_same_v1_relay_refuses_before_child_start(tmp_path: Path) -> None:
    """The pinned historical relay really advertises v1, but can hand off to the retired Python proxy."""
    _assert_installed_wheel()
    older = Path(os.environ["HOL_GUARD_MCP_PRE_RELAY_BINARY"]).resolve()
    caps = json.loads(subprocess.check_output([str(older), "capabilities", "--json"], timeout=20))
    assert caps["build_sha"] == _PRE_RELAY_SOURCE
    assert "mcp-stdio-relay-v1" in caps["features"] and launch.RELAY_FEATURE not in caps["features"]
    home = tmp_path.resolve()
    guard = home / "guard"
    workspace = home / "workspace"
    guard.mkdir(mode=0o700)
    workspace.mkdir(mode=0o700)
    sentinel = home / "started"
    server = home / "server.py"
    server.write_text(f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n")
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "HOL_GUARD_NATIVE": "force",
        "HOL_GUARD_NATIVE_BINARY": str(older),
    }
    command = [
        sys.executable,
        "-I",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "codex-mcp-proxy",
        f"--guard-home={guard}",
        f"--home={home}",
        f"--workspace={workspace}",
        "--server-name=synthetic",
        "--source-scope=global",
        f"--config-path={home / '.codex' / 'config.toml'}",
        "--transport=stdio",
        f"--command={sys.executable}",
        f"--arg={server}",
    ]
    result = subprocess.run(command, input="", capture_output=True, text=True, env=env, cwd=workspace, timeout=35)
    assert result.returncode == 1
    assert "hol-guard repair" in result.stderr
    assert not sentinel.exists() and not result.stdout

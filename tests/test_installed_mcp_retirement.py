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

try:
    import tomllib
except ImportError:
    import tomli as tomllib

import codex_plugin_scanner
from codex_plugin_scanner.guard.cli import commands_mcp_relay_launch as launch
from codex_plugin_scanner.guard.cli.install_commands import apply_managed_install
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.local_cli_trust import utc_now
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


def _publication_diagnostic(worker: HookWorker, expected_build: str) -> dict[str, object]:
    """Failure-only, bounded publication state; never log policy or integrity material."""
    from codex_plugin_scanner.guard.native_policy_publisher_transitions import loaded_transitions

    publisher = worker.policy_snapshot_publisher
    status = publisher._last_runtime_status
    capabilities = getattr(status, "capabilities", None)
    return {
        "publisher_error": publisher.last_error,
        "publisher_runtime_matches": getattr(capabilities, "build_sha", None) == expected_build,
        "transition_plan_loaded": loaded_transitions() is not None,
        "snapshot_available": publisher.current_snapshot_binding() is not None,
        "ack_target_bound": publisher._direct_lane_ack_target is not None,
        "ack_file_present": publisher._direct_lane_ack_path().is_file(),
        "evidence_bound": publisher._direct_lane_evidence_bound,
        "relay_view_bound": publisher._direct_lane_mcp_relay is not None,
        "resident_startup_required": publisher._resident_startup_required,
    }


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
            assert failure is None, (
                case.case_id,
                failure,
                _publication_diagnostic(worker, status.capabilities.build_sha),
            )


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


@pytest.mark.skipif(sys.platform != "linux", reason="historical same-v1 runtime artifact is Linux x86_64")
def test_installed_managed_reinstall_rebinds_saved_v1_launcher(
    installed_mcp_environment: tuple[mcp_gate.McpFixture, HookWorker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rebind an existing direct configuration through the real managed install transaction."""
    _assert_installed_wheel()
    fixture, worker = installed_mcp_environment
    older = Path(os.environ["HOL_GUARD_MCP_PRE_RELAY_BINARY"]).resolve()
    caps = json.loads(subprocess.check_output([str(older), "capabilities", "--json"], timeout=20))
    assert caps["build_sha"] == _PRE_RELAY_SOURCE
    assert "mcp-stdio-relay-v1" in caps["features"] and launch.RELAY_FEATURE not in caps["features"]
    current = native_runtime_status()
    assert current.identity and current.capabilities and launch.RELAY_FEATURE in current.capabilities.features
    lookup = mcp_gate.McpCase("saved-v1-lookup", "echo-ready", "lookup", {"query": "status"}, "allow")
    current_argv = mcp_gate._relay_command(lookup, fixture)
    assert current_argv[1] == "mcp-relay" and current_argv[3:6] == ["-m", "codex_plugin_scanner.cli", "guard"]
    config = fixture.home / ".codex" / "config.toml"
    config.write_text(
        'model = "fixture-model"\n'
        "[mcp_servers.echo-ready]\n"
        f"command = {json.dumps(str(older))}\n"
        f"args = {json.dumps(current_argv[1:])}\n"
        "[mcp_servers.unrelated-remote]\n"
        'url = "https://example.invalid/mcp"\n',
        encoding="utf-8",
    )
    original = tomllib.loads(config.read_text(encoding="utf-8"))
    assert original["mcp_servers"]["echo-ready"]["command"] == str(older)
    context = HarnessContext(
        home_dir=fixture.home,
        workspace_dir=fixture.worktree,
        guard_home=fixture.guard_home,
        home_override_explicit=True,
        workspace_override_explicit=True,
    )
    result = apply_managed_install("install", "codex", False, context, worker.store, str(fixture.worktree), utc_now())
    assert result["managed_install"]["active"] is True
    rebound = tomllib.loads(config.read_text(encoding="utf-8"))
    assert rebound["model"] == original["model"]
    assert rebound["mcp_servers"]["unrelated-remote"] == original["mcp_servers"]["unrelated-remote"]
    stored = rebound["mcp_servers"]["echo-ready"]
    assert Path(stored["command"]).resolve() == current.identity.path.resolve()
    assert stored["args"][0] == "mcp-relay"
    assert stored["args"][2:] == current_argv[3:]

    # Invoke the newly saved actual command, not a constructed CLI that could
    # conceal a failed reinstall or an unrebound launcher.
    def saved_launch(case: mcp_gate.McpCase, given_fixture: mcp_gate.McpFixture) -> list[str]:
        assert case.server == "echo-ready" and given_fixture == fixture
        return [stored["command"], *stored["args"]]

    monkeypatch.setattr(mcp_gate, "_relay_command", saved_launch)
    review = mcp_gate.McpCase("saved-v1-summarize", "echo-ready", "summarize", {"query": "status"}, "review")
    with mcp_gate.review_posture(worker), evidence_drained(worker):
        for case in (lookup, review):
            response, rows, identity = mcp_gate.replay(case, fixture, worker)
            failure = mcp_gate.mcp_failure(case, response, rows, identity)
            assert failure is None, (case.case_id, failure)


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
    # A saved direct launcher is not routed through the current CLI at
    # startup. Give the actual old native relay a missing fresh Guard
    # directory: its lane facts cannot be canonicalized and that historical
    # gate deterministically execs the original Python argv before spawning
    # the server. The argv points at this candidate, not an older Core.
    missing_home = home / "direct-guard-not-created"
    saved_config = home / ".codex" / "config.toml"
    saved_config.parent.mkdir(exist_ok=True)
    saved_args = [
        "mcp-relay",
        sys.executable,
        *(f"--guard-home={missing_home}" if arg.startswith("--guard-home=") else arg for arg in command[2:]),
    ]
    saved_config.write_text(
        f"[mcp_servers.synthetic]\ncommand = {json.dumps(str(older))}\nargs = {json.dumps(saved_args)}\n",
        encoding="utf-8",
    )
    saved = tomllib.loads(saved_config.read_text(encoding="utf-8"))["mcp_servers"]["synthetic"]
    # No checkout or user-site import can accidentally service the handoff.
    direct_env = {**env, "PYTHONPATH": "", "PYTHONNOUSERSITE": "1"}
    direct = subprocess.run(
        [saved["command"], *saved["args"]],
        input="",
        capture_output=True,
        text=True,
        env=direct_env,
        cwd=workspace,
        timeout=35,
    )
    assert direct.returncode == 1
    assert "python proxy: mcp_relay_facts_unavailable" in direct.stderr
    assert "hol-guard repair" in direct.stderr
    assert not sentinel.exists() and not direct.stdout

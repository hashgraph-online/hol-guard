"""Installed-wheel proof that retired Python MCP drivers cannot become a relay fallback."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile

import pytest

try:
    import tomllib
except ImportError:
    import tomli as tomllib

import codex_plugin_scanner
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import native_execution
from codex_plugin_scanner.guard.cli import commands_mcp_relay_launch as launch
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.mcp_discovery_client import DiscoveredHarnessMcpServer, discover_harness_mcp_servers
from codex_plugin_scanner.guard.native_command_control_binding import load_native_command_program_metadata
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore
from tests import benign_fp_gate_mcp as mcp_gate
from tests.benign_fp_gate_mcp_drain import evidence_drained
from tests.codex_toml_support import dump_toml
from tests.test_guard_benign_false_positive_gate import (
    gate_environment,  # noqa: F401
    isolated_gate_environment,
)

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
_RETIRED_RESIDENT_SESSION_CLIENT = (
    "mcp_stdio_session_open_native",
    "mcp_stdio_session_send_native",
    "mcp_stdio_session_recv_native",
    "mcp_stdio_session_close_native",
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
        for name in (
            "guard/cli/commands_mcp_relay_launch.py",
            "guard/cli/_commands_shared.py",
            "guard/native_execution.py",
            "guard/contracts/data/extensions/native-command-program.v1.json",
        ):
            assert (package / name).read_bytes() == archive.read("codex_plugin_scanner/" + name)
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    for name in _RETIRED:
        assert importlib.util.find_spec(f"codex_plugin_scanner.guard.{name}") is None
    assert not any(hasattr(native_execution, name) for name in _RETIRED_RESIDENT_SESSION_CLIENT)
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


def _assert_incompatible_previous_relay_refused(root: Path) -> None:
    """The installed CLI refuses before starting a synthetic server with a mismatched catalog."""
    from ci.gauntlet.windows_job import CREATE_SUSPENDED, KillOnCloseJob

    home, guard, workspace = root / "home", root / "guard", root / "workspace"
    for path in (home, guard, workspace):
        path.mkdir(parents=True)
    preserved = guard / "preexisting-fixture-state"
    preserved.write_bytes(b"prior state must remain untouched\n")
    sentinel = root / "server-started"
    server = root / "server.py"
    server.write_text(f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n", encoding="utf-8")
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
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
    # The old runtime is genuinely selected. If this regression launches it,
    # retire the entire Windows child tree by the existing kill-on-close job.
    job_context = KillOnCloseJob() if os.name == "nt" else nullcontext()
    with (
        job_context as job,
        tempfile.TemporaryFile(mode="w+b") as stdout,
        tempfile.TemporaryFile(mode="w+b") as stderr,
        subprocess.Popen(
            command,
            cwd=workspace,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            creationflags=CREATE_SUSPENDED if job is not None else 0,
        ) as session,
    ):
        try:
            if job is not None:
                job.assign_and_resume(session)  # pyright: ignore[reportArgumentType]
            exit_code = session.wait(timeout=35)
        finally:
            if session.poll() is None:
                if job is not None:
                    job.terminate()
                session.kill()
        stdout.seek(0)
        stderr.seek(0)
        assert exit_code == 1
        assert not stdout.read() and not sentinel.exists()
        message = stderr.read().decode("utf-8", errors="replace")
        assert "does not match the installed command-policy catalog" in message
        assert "HOL_GUARD_NATIVE_BINARY" in message and "hol-guard repair" in message
    # An incompatible packaged program must not be published or rewrite
    # authority or state in the synthetic Guard home to make an old runtime fit.
    assert not (guard / "native-runtime").exists()
    assert not (guard / "guard.db").exists()
    assert list(guard.iterdir()) == [preserved]
    assert preserved.read_bytes() == b"prior state must remain untouched\n"


def test_installed_mcp_relay_uses_real_native_decisions(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Current/same-program prior allow, review, setup; incompatible prior refuses and repairs."""
    manifest = _assert_installed_wheel()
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
        installed_program = load_native_command_program_metadata()
        previous_digests = (
            status.capabilities.program_digest,
            status.capabilities.catalog_digest,
            status.capabilities.trust_digest,
        )
        installed_digests = (
            installed_program.program_digest,
            installed_program.catalog_digest,
            installed_program.trust_digest,
        )
        assert all(previous_digests) and all(installed_digests)
        if previous_digests != installed_digests:
            previous_identity = status.identity
            old_manifest = previous
            refusal_root = tmp_path / "incompatible-prior"
            _assert_incompatible_previous_relay_refused(refusal_root)
            # Apply the advertised repair of clearing the stale override;
            # the current wheel is still installed and its original program
            # and executable are selected again. Do not modify the prior wheel.
            monkeypatch.delenv("HOL_GUARD_NATIVE_BINARY")
            monkeypatch.setenv("HOL_GUARD_NATIVE", "auto")
            status = native_runtime_status()
            assert status.available and status.compatible and status.identity and status.capabilities
            assert status.identity.sha256 == manifest["runtime_sha256"]
            assert status.capabilities.build_sha == manifest["source_sha"]
            assert launch.RELAY_FEATURE in status.capabilities.features
            observed_prior, _ = _manifest_for_bundled_identity(previous_identity, expected_package_version="3.62.0")
            assert observed_prior == old_manifest
            with previous_identity.path.open("rb") as binary:
                assert hashlib.file_digest(binary, "sha256").hexdigest() == previous_identity.sha256
            # The live fixture expects a named compiled runtime; pin the
            # now-verified current bundled executable for the actual calls.
            monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
            monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(status.identity.path))
        else:
            assert launch._previous_stable_relay_executable(tmp_path) == status.identity.path
    fixture, worker = request.getfixturevalue("installed_mcp_environment")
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


@pytest.fixture
def isolated_reinstall_environment(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[tuple[mcp_gate.McpFixture, HookWorker]]:
    """A store no earlier case has granted the legacy shared server identity in."""
    with isolated_gate_environment(tmp_path_factory) as environment:
        yield environment


@pytest.mark.native_mcp_relay
@pytest.mark.skipif(sys.platform != "linux", reason="historical same-v1 runtime artifact is Linux x86_64")
def test_installed_managed_reinstall_rebinds_saved_v1_launcher(
    isolated_reinstall_environment: tuple[mcp_gate.McpFixture, HookWorker],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Rebind an active install through the real location-explicit installed CLI."""
    _assert_installed_wheel()
    fixture, worker = isolated_reinstall_environment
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
    server_command, *server_args = mcp_gate.server_command(fixture.home, "echo-ready")
    config.write_text(
        'model = "fixture-model"\n'
        "[mcp_servers.echo-ready]\n"
        f"command = {json.dumps(server_command)}\n"
        f"args = {json.dumps(server_args)}\n"
        "[mcp_servers.unrelated-remote]\n"
        'url = "https://example.invalid/mcp"\n',
        encoding="utf-8",
    )

    # Naming all three existing locations routes the installed CLI through its
    # ordinary lifecycle gate and managed install transaction, not the desktop
    # healthy-hook reconciliation shortcut. The fixture's isolated lifecycle
    # authority starts unenrolled; do not mock or waive the gate.
    install_argv = [
        "guard",
        "install",
        "codex",
        "--home",
        str(fixture.home),
        "--guard-home",
        str(fixture.guard_home),
        "--workspace",
        str(fixture.worktree),
        "--json",
    ]

    def install() -> dict:
        capsys.readouterr()
        exit_code = main(install_argv)
        captured = capsys.readouterr()
        assert exit_code == 0, captured.err
        payload = json.loads(captured.out)
        assert payload["managed_install"]["active"] is True
        assert payload.get("status") != "current", "reconciliation shortcut did not run a transaction"
        return payload

    def discovered_ready_connection() -> DiscoveredHarnessMcpServer:
        server = mcp_gate._identity(lookup, fixture)
        matches = [
            candidate
            for candidate in discover_harness_mcp_servers(
                home_dir=fixture.home,
                guard_home=fixture.guard_home,
                workspace_dir=fixture.worktree,
            )
            if candidate.harness == "codex" and candidate.server_identity.identity_hash == server.identity_hash
        ]
        assert len(matches) == 1
        match = matches[0]
        connection = match.connection_identity
        assert connection is not None
        assert match.identity.identity_hash == connection.identity_hash
        return match

    install()
    before_connection = discovered_ready_connection()
    # The real installer observed a scoped connection, so an administrator
    # grants that exact identity, never the legacy shared server hash. Set
    # the grant before the old-launcher/reinstall transition.
    mcp_gate.allow_ready_server(worker.store, before_connection.server_identity, connection=before_connection.identity)
    mcp_gate.assert_ready_connection_grant(worker.store, before_connection.server_identity, before_connection.identity)
    active = tomllib.loads(config.read_text(encoding="utf-8"))
    previous_bytes = config.read_bytes()
    saved = active["mcp_servers"]["echo-ready"]
    assert Path(saved["command"]).resolve() == current.identity.path.resolve()
    assert saved["args"][0] == "mcp-relay"
    # Model a still-active, healthy install whose one saved launcher points
    # at the historical direct executable. Preserve the rest of that install.
    saved["command"] = str(older)
    saved["args"] = current_argv[1:]
    config.write_text(dump_toml(active, original=previous_bytes), encoding="utf-8")
    original = tomllib.loads(config.read_text(encoding="utf-8"))
    assert original["mcp_servers"]["echo-ready"]["command"] == str(older)
    assert any(row["harness"] == "codex" and row["active"] for row in worker.store.list_managed_installs())
    install()
    after_connection = discovered_ready_connection()
    assert after_connection.identity == before_connection.identity
    assert after_connection.connection_identity == before_connection.connection_identity
    assert after_connection.server_identity == before_connection.server_identity
    # Reinstall must keep the same exact tool grant; the call driver must
    # not seed a new one after repair and conceal lost state.
    mcp_gate.assert_ready_connection_grant(worker.store, after_connection.server_identity, after_connection.identity)
    legacy_id = f"local-cli.mcp-{after_connection.server_identity.identity_hash[:8]}"
    assert after_connection.identity.cli_id != legacy_id
    assert worker.store.read_local_cli_grant(legacy_id) is None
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
            response, rows, identity = mcp_gate.replay(
                case, fixture, worker, existing_ready_connection=after_connection.identity
            )
            failure = mcp_gate.mcp_failure(case, response, rows, identity)
            error = response.get("error")
            data = error.get("data", {}) if isinstance(error, dict) else {}
            reason_code = data.get("guardReasonCode") if isinstance(data, dict) else None
            assert failure is None, (case.case_id, reason_code, len(rows), failure)
    assert worker.store.read_local_cli_grant(legacy_id) is None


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

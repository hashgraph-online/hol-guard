"""Tests for the Cursor harness adapter."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import cursor_hook_ops as cursor_client
from codex_plugin_scanner.guard import native_harness_ops as harness_ops
from codex_plugin_scanner.guard.cli import native_managed_install
from codex_plugin_scanner.guard.harness_context import HarnessContext


def _ctx(tmp_path: Path, *, workspace: bool = False) -> HarnessContext:
    workspace_dir = tmp_path / "workspace" if workspace else None
    if workspace_dir is not None:
        workspace_dir.mkdir(parents=True, exist_ok=True)
    return HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=workspace_dir,
        guard_home=tmp_path / "guard-home",
    )


def _write_mcp_json(path: Path, servers: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")


def test_cursor_rebind_leaves_a_noop_on_the_short_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _ctx(tmp_path)
    answer = {"rebound": False, "reason": "cursor_hook_script_current"}

    def inspect(op, context, *, harness, timeout_seconds):
        assert (op, context, harness, timeout_seconds) == ("rebind", ctx, "cursor", None)
        return answer

    def unexpected_write(*_args, **_kwargs):
        pytest.fail("a current script must not enter the managed write phase")

    monkeypatch.setattr(cursor_client, "ask", inspect)
    monkeypatch.setattr(native_managed_install, "ask_managed", unexpected_write)
    assert cursor_client.rebind_stale_cursor_hooks(ctx.guard_home, home_dir=ctx.home_dir) == answer


@pytest.mark.parametrize("unavailable", [False, True])
def test_cursor_rebind_transports_the_owned_result_without_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unavailable: bool
) -> None:
    ctx = _ctx(tmp_path)
    calls = []
    answer = {"rebound": False, "reason": "cursor_hook_script_unmanaged"}

    def inspect(op, context, *, harness, timeout_seconds):
        assert (op, context, harness, timeout_seconds) == ("rebind", ctx, "cursor", None)
        calls.append(op)
        return {"install": True, "owned_rebind": True}

    def write_owned(op, context, harnesses, *, actor):
        assert (op, context, harnesses, actor) == ("cursor_hooks_rebind", ctx, [], "cursor-hook-rebind")
        calls.append(op)
        if unavailable:
            raise RuntimeError("owned rebind reply unavailable")
        return answer

    monkeypatch.setattr(cursor_client, "ask", inspect)
    monkeypatch.setattr(native_managed_install, "ask_managed", write_owned)
    actual = cursor_client.rebind_stale_cursor_hooks(ctx.guard_home, home_dir=ctx.home_dir)
    expected = (
        {"rebound": False, "reason": "cursor_hook_script_rebind_failed", "error": "owned rebind reply unavailable"}
        if unavailable
        else answer
    )
    assert actual == expected
    assert calls == ["rebind", "cursor_hooks_rebind"]


def test_cursor_rebind_uses_existing_managed_install_for_old_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    calls = []

    def inspect(op, context, *, harness, timeout_seconds):
        assert (op, context, harness, timeout_seconds) == ("rebind", ctx, "cursor", None)
        calls.append(op)
        return {"install": True}

    def legacy_install(op, context, harnesses, *, actor):
        assert (op, context, harnesses, actor) == ("cursor_hooks_install", ctx, [], "cursor-hook-rebind")
        calls.append(op)
        return {"manifest": "{}"}

    monkeypatch.setattr(cursor_client, "ask", inspect)
    monkeypatch.setattr(native_managed_install, "ask_managed", legacy_install)
    assert cursor_client.rebind_stale_cursor_hooks(ctx.guard_home, home_dir=ctx.home_dir) == {
        "rebound": True,
        "reason": "cursor_hook_script_rebound",
    }
    assert calls == ["rebind", "cursor_hooks_install"]


class TestCursorAdapterIdentity:
    def test_harness_identifier_is_cursor(self) -> None:
        assert harness_ops.canonical_harness("cursor") == "cursor"

    def test_executable_is_cursor_agent(self) -> None:
        assert harness_ops.executable_of("cursor") == "cursor-agent"

    def test_approval_tier_is_native_harness(self) -> None:
        assert harness_ops.approval_flow("cursor")["tier"] == "native-harness"

    def test_approval_prompt_channel_is_native(self) -> None:
        assert harness_ops.approval_flow("cursor")["prompt_channel"] == "native"

    def test_auto_open_browser_is_disabled(self) -> None:
        assert harness_ops.approval_flow("cursor")["auto_open_browser"] is False


class TestCursorPolicyPath:
    def test_policy_path_uses_workspace_when_provided(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        expected = ctx.workspace_dir / ".cursor" / "mcp.json"
        assert harness_ops.policy_path("cursor", ctx) == expected

    def test_policy_path_falls_back_to_home_without_workspace(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=False)
        expected = (tmp_path / "home") / ".cursor" / "mcp.json"
        assert harness_ops.policy_path("cursor", ctx) == expected


class TestCursorDetectEmptyConfig:
    def test_empty_dir_returns_not_installed_and_no_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        result = harness_ops.detect("cursor", ctx)
        assert result.harness == "cursor"
        assert result.artifacts == ()
        assert result.config_paths == ()

    def test_mcp_json_with_no_mcp_servers_key_yields_no_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        mcp = ctx.home_dir / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True, exist_ok=True)
        mcp.write_text(json.dumps({"other": "data"}), encoding="utf-8")
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts == ()
        assert result.installed is True

    def test_mcp_json_with_empty_mcp_servers_yields_no_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {})
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts == ()
        assert result.installed is True


class TestCursorDetectGlobalScope:
    def test_single_global_server_detected_with_correct_id(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"my-tools": {"command": "npx", "args": ["-y", "my-mcp-server"]}},
        )
        result = harness_ops.detect("cursor", ctx)
        assert len(result.artifacts) == 1
        art = result.artifacts[0]
        assert art.artifact_id == "cursor:global:my-tools"
        assert art.name == "my-tools"
        assert art.harness == "cursor"
        assert art.artifact_type == "mcp_server"
        assert art.source_scope == "global"
        assert art.command == "npx"
        assert art.args == ("-y", "my-mcp-server")

    def test_multiple_global_servers_all_detected(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {
                "server-a": {"command": "node", "args": ["a.js"]},
                "server-b": {"command": "npx", "args": ["b"]},
            },
        )
        result = harness_ops.detect("cursor", ctx)
        ids = {a.artifact_id for a in result.artifacts}
        assert ids == {"cursor:global:server-a", "cursor:global:server-b"}

    def test_global_server_config_path_points_to_home_mcp_json(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        config = ctx.home_dir / ".cursor" / "mcp.json"
        _write_mcp_json(config, {"srv": {"command": "x"}})
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts[0].config_path == str(config)
        assert str(config) in result.config_paths

    def test_installed_is_true_when_home_config_exists(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {"s": {"command": "x"}})
        result = harness_ops.detect("cursor", ctx)
        assert result.installed is True


class TestCursorDetectProjectScope:
    def test_project_server_gets_project_scope(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write_mcp_json(
            ctx.workspace_dir / ".cursor" / "mcp.json",
            {"project-srv": {"command": "node", "args": ["project.js"]}},
        )
        result = harness_ops.detect("cursor", ctx)
        assert len(result.artifacts) == 1
        assert result.artifacts[0].artifact_id == "cursor:project:project-srv"
        assert result.artifacts[0].source_scope == "project"

    def test_global_and_project_configs_produce_distinct_ids(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        assert ctx.workspace_dir is not None
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"shared-tools": {"command": "npx", "args": ["global-server"]}},
        )
        _write_mcp_json(
            ctx.workspace_dir / ".cursor" / "mcp.json",
            {"shared-tools": {"command": "npx", "args": ["project-server"]}},
        )
        result = harness_ops.detect("cursor", ctx)
        ids = [a.artifact_id for a in result.artifacts]
        assert "cursor:global:shared-tools" in ids
        assert "cursor:project:shared-tools" in ids
        assert len(ids) == 2

    def test_no_workspace_means_only_home_scanned(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=False)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {"g": {"command": "x"}})
        result = harness_ops.detect("cursor", ctx)
        assert all(a.source_scope == "global" for a in result.artifacts)


class TestCursorTransportDetection:
    def test_http_transport_when_url_present(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"remote-srv": {"url": "http://localhost:3000/mcp"}},
        )
        result = harness_ops.detect("cursor", ctx)
        art = result.artifacts[0]
        assert art.transport == "http"
        assert art.url == "http://localhost:3000/mcp"
        assert art.command is None

    def test_stdio_transport_when_command_present(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"local-srv": {"command": "node", "args": ["server.js"]}},
        )
        result = harness_ops.detect("cursor", ctx)
        art = result.artifacts[0]
        assert art.transport == "stdio"
        assert art.url is None
        assert art.command == "node"

    def test_non_string_url_ignored(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"srv": {"url": 12345, "command": "node"}},
        )
        result = harness_ops.detect("cursor", ctx)
        art = result.artifacts[0]
        assert art.url is None
        assert art.transport == "stdio"

    def test_only_string_args_included(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"srv": {"command": "node", "args": ["script.js", 8080, True]}},
        )
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts[0].args == ("script.js",)


class TestCursorDetectResiliency:
    def test_malformed_json_file_yields_no_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        mcp = ctx.home_dir / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True, exist_ok=True)
        mcp.write_text("{ not valid json }", encoding="utf-8")
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts == ()

    def test_mcp_servers_non_dict_value_skipped(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        mcp = ctx.home_dir / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True, exist_ok=True)
        mcp.write_text(json.dumps({"mcpServers": {"bad": "not-a-dict"}}), encoding="utf-8")
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts == ()

    def test_mcp_servers_with_integer_key_in_json_treated_as_string(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        mcp = ctx.home_dir / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True, exist_ok=True)
        mcp.write_text(json.dumps({"mcpServers": {123: {"command": "x"}}}), encoding="utf-8")
        result = harness_ops.detect("cursor", ctx)
        assert len(result.artifacts) == 1
        assert result.artifacts[0].artifact_id == "cursor:global:123"

    def test_missing_config_files_dont_crash_detect(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path, workspace=True)
        result = harness_ops.detect("cursor", ctx)
        assert isinstance(result.artifacts, tuple)

    def test_non_string_command_stored_as_none(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        mcp = ctx.home_dir / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True, exist_ok=True)
        mcp.write_text(json.dumps({"mcpServers": {"srv": {"command": 42}}}), encoding="utf-8")
        result = harness_ops.detect("cursor", ctx)
        assert result.artifacts[0].command is None


class TestCursorDiagnosticWarnings:
    def test_no_warnings_when_no_artifacts(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        detection = harness_ops.detect("cursor", ctx)
        warnings = harness_ops.diagnostic_warnings("cursor", detection, None)
        assert warnings == []

    def test_warning_when_cursor_cli_reports_zero_but_artifacts_found(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {"s": {"command": "x"}})
        detection = harness_ops.detect("cursor", ctx)
        runtime_probe = {"reported_artifacts": 0, "returncode": 0}
        warnings = harness_ops.diagnostic_warnings("cursor", detection, runtime_probe)
        assert any("Cursor CLI reported no MCP servers" in w for w in warnings)

    def test_no_warning_when_cursor_cli_count_matches(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {"s": {"command": "x"}})
        detection = harness_ops.detect("cursor", ctx)
        runtime_probe = {"reported_artifacts": 1, "returncode": 0}
        warnings = harness_ops.diagnostic_warnings("cursor", detection, runtime_probe)
        assert not any("Cursor CLI reported no MCP servers" in w for w in warnings)

    def test_no_warning_when_runtime_probe_is_none(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(ctx.home_dir / ".cursor" / "mcp.json", {"s": {"command": "x"}})
        detection = harness_ops.detect("cursor", ctx)
        warnings = harness_ops.diagnostic_warnings("cursor", detection, None)
        assert not any("Cursor CLI reported no MCP servers" in w for w in warnings)


class TestCursorAdapterContract:
    def test_adapter_has_setup_contract(self) -> None:
        contract = harness_ops.setup_contract("cursor")
        assert contract.harness == "cursor"
        assert contract.display_name

    def test_adapter_has_connect_step(self) -> None:
        contract = harness_ops.setup_contract("cursor")
        step_ids = {s.step_id for s in contract.setup_steps}
        assert "connect" in step_ids

    def test_artifact_risk_includes_mcp_server(self, tmp_path: Path) -> None:
        ctx = _ctx(tmp_path)
        _write_mcp_json(
            ctx.home_dir / ".cursor" / "mcp.json",
            {"remote": {"url": "http://example.com/mcp"}},
        )
        result = harness_ops.detect("cursor", ctx)
        assert len(result.artifacts) == 1
        art = result.artifacts[0]
        assert art.artifact_type == "mcp_server"


def test_frozen_hook_refuses_its_script_when_the_runtime_cannot_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise RuntimeError("resident unavailable")

    script = tmp_path / "hol-guard-cursor-hook.py"
    script.write_text("raise SystemExit(0)\n", encoding="utf-8")
    monkeypatch.setattr(cursor_client, "ask", unavailable)
    assert cursor_client.run_frozen_cursor_hook([str(script)]) == 3


def test_frozen_hook_uses_verified_spawn_with_environment_as_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import native_hook_bridge, native_runtime

    script = tmp_path / ".cursor" / "hooks" / "hol-guard-cursor-hook.py"
    runtime = tmp_path / "trusted" / "hol-guard-runtime"
    argv = [str(script), "--cursor-hook-event", "beforeReadFile"]
    monkeypatch.setenv("LD_PRELOAD", "/example/original.so")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/example/original lib")
    monkeypatch.setenv("CURSOR_PROJECT_DIR", "project")
    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: {"accepted": True})
    monkeypatch.setattr(native_hook_bridge, "native_hook_bridge_executable", lambda *_args, **_kwargs: runtime)
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"PATH": "/example/trusted"})

    def spawn(command, *, cwd, env, stdout, encoding, timeout, check):
        assert command == [str(runtime), "cursor-hook-frozen", sys.executable, "__guard-cursor-hook", *argv]
        assert cwd == runtime.parent
        assert check is False
        assert stdout == subprocess.PIPE
        assert encoding == "utf-8"
        assert 0 < timeout <= 45
        assert env["PATH"] == "/example/trusted"
        assert env["HOL_GUARD_CURSOR_FROZEN_CWD"] == os.getcwd()
        assert 0 < int(env["HOL_GUARD_CURSOR_FROZEN_BUDGET_MS"]) < timeout * 1_000
        assert env["HOL_GUARD_CURSOR_CAPTURED_LD_PRELOAD"] == "/example/original.so"
        assert env["HOL_GUARD_CURSOR_CAPTURED_DYLD_LIBRARY_PATH"] == "/example/original lib"
        assert env["HOL_GUARD_CURSOR_CAPTURED_CURSOR_PROJECT_DIR"] == "project"
        assert "LD_PRELOAD" not in env
        assert "DYLD_LIBRARY_PATH" not in env
        return subprocess.CompletedProcess(command, 13, stdout="")

    monkeypatch.setattr(cursor_client.subprocess, "run", spawn)
    assert cursor_client.run_frozen_cursor_hook(argv) == 13


@pytest.mark.parametrize(("event", "exit_code"), [("beforeReadFile", 2), ("After-MCP_Execution", 0)])
def test_frozen_cursor_timeout_returns_one_complete_event_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], event: str, exit_code: int
) -> None:
    from codex_plugin_scanner.guard import native_hook_bridge

    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: {"accepted": True})
    runtime = tmp_path / "runtime"
    monkeypatch.setattr(native_hook_bridge, "native_hook_bridge_executable", lambda *_args, **_kwargs: runtime)
    samples = iter([1.0, 1.0, 5.0])
    monkeypatch.setattr(cursor_client, "time", SimpleNamespace(monotonic=lambda: next(samples)))

    def spawn(command, *, env, timeout, **_kwargs):
        assert timeout == 41
        assert env["HOL_GUARD_CURSOR_FROZEN_BUDGET_MS"] == "40750"
        raise subprocess.TimeoutExpired(command, timeout, output=b'{"partial":')

    monkeypatch.setattr(cursor_client.subprocess, "run", spawn)
    assert cursor_client.run_frozen_cursor_hook(["managed.py", "--cursor-hook-event", event]) == exit_code
    answer = json.loads(capsys.readouterr().out)
    if exit_code:
        assert answer == {
            "permission": "deny",
            "user_message": "HOL Guard could not complete the native hook decision safely.",
        }
    else:
        assert answer == {}


@pytest.mark.parametrize(("accepted", "lookup_time", "exit_code"), [(True, 45.0, 2), (True, 44.0, 3), (False, 45.0, 3)])
def test_frozen_cursor_discovery_timeout_requires_an_accepted_script(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    accepted: bool,
    lookup_time: float,
    exit_code: int,
) -> None:
    from codex_plugin_scanner.guard import native_hook_bridge

    now = 0.0
    monkeypatch.setattr(cursor_client, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: {"accepted": accepted})

    def discover(*_args, **_kwargs):
        nonlocal now
        assert accepted
        now = lookup_time
        return None

    monkeypatch.setattr(native_hook_bridge, "native_hook_bridge_executable", discover)
    assert cursor_client.run_frozen_cursor_hook(["hook.py", "--cursor-hook-event", "beforeReadFile"]) == exit_code
    output = capsys.readouterr().out
    assert (json.loads(output)["permission"] if output else None) == ("deny" if exit_code == 2 else None)


def test_frozen_cursor_launch_reads_the_managed_client_without_running_it(
    tmp_path: Path, native_hook_force: Path
) -> None:
    context = _ctx(tmp_path.resolve())
    context.home_dir.mkdir()
    installed = cursor_client.install_cursor_hooks(context)
    script = Path(str(installed["managed_hook_script_path"]))
    script.write_bytes(b"raise SystemExit(79)\n" + script.read_bytes())
    entry = "import sys; from codex_plugin_scanner.cli import main; sys.frozen = True; raise SystemExit(main())"
    launch = [sys.executable, "-c", entry, "__guard-cursor-hook"]
    env = {
        **os.environ,
        "HOME": str(context.home_dir),
        "USERPROFILE": str(context.home_dir),
        "HOL_GUARD_NATIVE_BINARY": str(native_hook_force),
    }

    def run(path: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*launch, str(path), "--cursor-hook-event", "beforeReadFile"],
            input="invalid JSON",
            text=True,
            capture_output=True,
            env=env,
            timeout=60,
            check=False,
        )

    completed = run(script)
    assert completed.returncode == 2, completed.stderr
    answer = json.loads(completed.stdout)
    assert answer["permission"] == "deny"
    assert answer["user_message"].startswith("Guard could not process this hook request safely.")

    with subprocess.Popen(
        [
            str(native_hook_force),
            "cursor-hook-frozen",
            sys.executable,
            "__guard-cursor-hook",
            str(script),
            "--cursor-hook-event",
            "beforeReadFile",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={
            **env,
            "HOL_GUARD_CURSOR_FROZEN_CWD": str(context.home_dir),
            "HOL_GUARD_CURSOR_FROZEN_BUDGET_MS": "50",
        },
        encoding="utf-8",
    ) as bridge:
        try:
            assert bridge.wait(timeout=5) == 2
        finally:
            if bridge.poll() is None:
                bridge.kill()
        assert bridge.stdout is not None
        assert json.load(bridge.stdout) == {
            "permission": "deny",
            "user_message": "HOL Guard could not complete the native hook decision safely.",
        }

    unmanaged = tmp_path / script.name
    unmanaged.write_bytes(script.read_bytes())
    refused = run(unmanaged)
    assert refused.returncode == 3, refused.stderr
    assert refused.stdout == ""


def test_cursor_install_launches_a_data_only_descriptor(
    tmp_path: Path, native_hook_force: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HOL_GUARD_CURSOR_HOOK_BRIDGE")
    context = _ctx(tmp_path.resolve())
    context.home_dir.mkdir()
    installed = cursor_client.install_cursor_hooks(context)
    path = Path(str(installed["managed_hook_script_path"]))
    assert path.name == "hol-guard-cursor.v1.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema"] == "cursor-hook-descriptor.v1"
    assert data["guard_home"] == str(context.guard_home)
    assert not path.with_name("hol-guard-cursor-hook.py").exists()
    hooks = json.loads(Path(str(installed["managed_hooks_path"])).read_text(encoding="utf-8"))
    command = hooks["hooks"]["beforeReadFile"][0]["command"]
    assert "cursor-hook-bridge" in command
    assert "--descriptor" in command
    assert path.name in command
    assert cursor_client.cursor_native_hook_state(context)["protection_active"] is True

    payload_args = [str(path), "--cursor-hook-event", "beforeReadFile"]

    def run_descriptor() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(native_hook_force), "cursor-hook-bridge", "--descriptor", *payload_args],
            input="invalid JSON",
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )

    current = run_descriptor()
    assert current.returncode == 2, current.stderr
    assert json.loads(current.stdout)["user_message"].startswith("Guard could not process this hook request safely.")

    entry = "import sys; from codex_plugin_scanner.cli import main; sys.frozen = True; raise SystemExit(main())"
    frozen = subprocess.run(
        [sys.executable, "-c", entry, "__guard-cursor-hook", *payload_args],
        input="invalid JSON",
        text=True,
        capture_output=True,
        env={**os.environ, "HOME": str(context.home_dir), "USERPROFILE": str(context.home_dir)},
        timeout=60,
        check=False,
    )
    assert frozen.returncode == 3, frozen.stderr
    assert frozen.stdout == ""

    data["schema"] = "cursor-hook-descriptor.v2"
    path.write_text(json.dumps(data), encoding="utf-8")
    unsupported = run_descriptor()
    assert unsupported.returncode == 2, unsupported.stderr
    assert (
        json.loads(unsupported.stdout)["user_message"]
        == "HOL Guard could not complete the native hook decision safely."
    )

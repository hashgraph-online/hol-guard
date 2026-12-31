"""Tests for the Cursor native hook launch paths."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import cursor_hook_ops as cursor_client
from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.cursor_test_support import install_native_cursor_fixture


@pytest.fixture
def cursor_hook_context(tmp_path: Path) -> HarnessContext:
    root = tmp_path.resolve()
    context = HarnessContext(home_dir=root / "home", workspace_dir=None, guard_home=root / "guard-home")
    context.home_dir.mkdir()
    return context


def test_frozen_hook_refuses_its_script_when_the_runtime_cannot_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise RuntimeError("resident unavailable")

    script = tmp_path / "hol-guard-cursor-hook.py"
    script.write_text("raise SystemExit(0)\n", encoding="utf-8")
    monkeypatch.setattr(cursor_client, "ask", unavailable)
    assert cursor_client.run_frozen_cursor_hook([str(script)]) == 3


@pytest.mark.parametrize("field", ["transport", "replies"])
def test_cursor_rejects_mismatched_launch_before_discovery(monkeypatch: pytest.MonkeyPatch, field: str) -> None:
    from codex_plugin_scanner.guard import native_runtime

    plan = {**_launch_plan(2), field: {"source": [["other", "other", None]]}}
    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: plan)
    monkeypatch.setattr(native_runtime, "persistent_executable", lambda *_a, **_kw: pytest.fail("unexpected launch"))
    assert cursor_client.run_frozen_cursor_hook(["hook.py", "--cursor-hook-event", "beforeReadFile"]) == 2


def test_frozen_hook_uses_verified_spawn_with_environment_as_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    script = tmp_path / ".cursor" / "hooks" / "hol-guard-cursor-hook.py"
    runtime = tmp_path / "trusted" / "hol-guard-runtime"
    argv = [str(script), "--cursor-hook-event", "beforeReadFile"]
    monkeypatch.setenv("LD_PRELOAD", "/example/original.so")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/example/original lib")
    monkeypatch.setenv("CURSOR_PROJECT_DIR", "project")
    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: {"accepted": True})
    monkeypatch.setattr(
        native_runtime, "runtime_for_call", lambda *_args, **_kwargs: (SimpleNamespace(path=runtime), ())
    )
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"PATH": "/example/trusted"})

    def spawn(command, *, cwd, env, stdout, encoding, timeout, check):
        assert command == [str(runtime), "cursor-hook-frozen-managed", sys.executable, "__guard-cursor-hook", *argv]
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
        return subprocess.CompletedProcess(command, 2, stdout='{"permission":"deny"}\n')

    monkeypatch.setattr(cursor_client.subprocess, "run", spawn)
    assert cursor_client.run_frozen_cursor_hook(argv) == 2


def _launch_plan(code: int) -> dict[str, object]:
    return {"accepted": True, "unavailable": "observer" if code == 0 else "deny"}


@pytest.mark.parametrize(
    ("status", "output"),
    [
        (0, "{}\n"),
        (0, '{"permission":"allow"}\n'),
        (0, '{"permission":"ask"}\n'),
        (2, '{"permission":"deny"}\n'),
        (3, ""),
    ],
)
def test_frozen_cursor_dispatch_checks_managed_script_in_the_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], status: int, output: str
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    launcher = tmp_path / "hol-guard-runtime"
    argv = [".cursor/hooks/hol-guard-cursor-hook.py", "--cursor-hook-event", "beforeReadFile"]
    monkeypatch.setattr(sys, "frozen", True, raising=False)

    def discover(feature, **_kwargs):
        assert feature == "cursor-hook-frozen-managed-v1"
        return launcher

    def run(command, **_kwargs):
        assert command == [str(launcher), "cursor-hook-frozen-managed", sys.executable, "__guard-cursor-hook", *argv]
        return subprocess.CompletedProcess(command, status, stdout=output)

    monkeypatch.setattr(native_runtime, "persistent_executable", discover)
    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: _launch_plan(2))
    monkeypatch.setattr(cursor_client.subprocess, "run", run)
    assert cursor_client.run_frozen_cursor_hook(argv) == status
    assert capsys.readouterr().out == output


@pytest.mark.parametrize(("event", "exit_code"), [("beforeReadFile", 2), ("After-MCP_Execution", 0)])
@pytest.mark.parametrize("frozen", [False, True], ids=["legacy", "managed"])
def test_frozen_cursor_timeout_returns_one_complete_event_response(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    event: str,
    exit_code: int,
    frozen: bool,
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    monkeypatch.setattr(sys, "frozen", frozen, raising=False)
    now = 1.0
    plan_calls = []

    def plan(*_args, **kwargs):
        assert kwargs["args"] == ["--cursor-hook-event", event]
        plan_calls.append(kwargs["timeout_seconds"])
        if kwargs["timeout_seconds"] <= 0:
            raise TimeoutError("hook deadline expired")
        return _launch_plan(exit_code)

    runtime = tmp_path / "runtime"

    def discover(*_args, **_kwargs):
        nonlocal now
        now = 5.0
        return runtime

    def spawn(command, *, env, timeout, **_kwargs):
        nonlocal now
        assert timeout == 41
        assert env["HOL_GUARD_CURSOR_FROZEN_BUDGET_MS"] == "40750"
        assert command[1] == "cursor-hook-frozen-managed"
        now += timeout
        raise subprocess.TimeoutExpired(command, timeout, output=b'{"partial":')

    monkeypatch.setattr(cursor_client, "ask", plan)
    monkeypatch.setattr(native_runtime, "persistent_executable", discover)
    monkeypatch.setattr(
        native_runtime, "runtime_for_call", lambda *a, **kw: (SimpleNamespace(path=discover(*a, **kw)), ())
    )
    monkeypatch.setattr(cursor_client, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(cursor_client.subprocess, "run", spawn)
    assert cursor_client.run_frozen_cursor_hook(["managed.py", "--cursor-hook-event", event]) == exit_code
    assert plan_calls == [45.0]
    answer = json.loads(capsys.readouterr().out)
    if exit_code:
        assert answer == {
            "permission": "deny",
            "user_message": "HOL Guard could not complete the native hook decision safely.",
        }
    else:
        assert answer == {}


@pytest.mark.parametrize(
    ("accepted", "lookup_time", "event", "error", "exit_code"),
    [
        (True, 45.0, "beforeReadFile", False, 2),
        (True, 44.0, "beforeReadFile", False, 2),
        (True, 44.0, "afterMCPExecution", False, 0),
        (True, 44.0, "sessionStart", False, 0),
        (True, 44.0, "beforeReadFile", True, 2),
        (False, 45.0, "beforeReadFile", False, 3),
    ],
)
def test_frozen_cursor_discovery_failure_requires_an_accepted_script(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    accepted: bool,
    lookup_time: float,
    event: str,
    error: bool,
    exit_code: int,
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    now = 0.0
    monkeypatch.setattr(cursor_client, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(
        cursor_client, "ask", lambda *_args, **_kwargs: _launch_plan(exit_code) if accepted else {"accepted": False}
    )

    def discover(*_args, **_kwargs):
        nonlocal now
        assert accepted
        now = lookup_time
        if error:
            raise OSError("runtime copy could not be published")
        return None

    monkeypatch.setattr(native_runtime, "runtime_for_call", discover)
    assert cursor_client.run_frozen_cursor_hook(["hook.py", "--cursor-hook-event", event]) == exit_code
    output = capsys.readouterr().out
    if exit_code == 2:
        assert json.loads(output)["permission"] == "deny"
    elif exit_code == 0:
        assert json.loads(output) == {}
    else:
        assert output == ""


@pytest.mark.parametrize(
    ("child_code", "child_output"),
    [
        (-9, ""),
        (0, '{"permission":"deny"}'),
        (2, '{"permission":"allow"}'),
        (0, '{"permission":null}'),
        (0, '{"permission":"deny","permission":"allow"}'),
        (2, "{}"),
        (2, '{"permission":'),
        (0, "[]"),
    ],
)
def test_frozen_cursor_incomplete_reply_uses_the_event_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    child_code: int,
    child_output: str,
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: _launch_plan(2))
    runtime = tmp_path / "runtime"
    monkeypatch.setattr(
        native_runtime, "runtime_for_call", lambda *_args, **_kwargs: (SimpleNamespace(path=runtime), ())
    )
    monkeypatch.setattr(
        cursor_client.subprocess,
        "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, child_code, stdout=child_output),
    )

    assert cursor_client.run_frozen_cursor_hook(["hook.py", "--cursor-hook-event", "beforeReadFile"]) == 2
    assert json.loads(capsys.readouterr().out) == {
        "permission": "deny",
        "user_message": "HOL Guard could not complete the native hook decision safely.",
    }


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"unavailable_code": 0, "unavailable_stdout": '{"permission":"allow"}'},
        {"unavailable": "unknown"},
        {"unavailable": []},
    ],
)
def test_frozen_cursor_missing_or_invalid_plan_never_grants_permission(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fields: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard import native_runtime

    monkeypatch.setattr(cursor_client, "ask", lambda *_args, **_kwargs: {"accepted": True, **fields})
    monkeypatch.setattr(native_runtime, "runtime_for_call", lambda *_args, **_kwargs: None)
    assert cursor_client.run_frozen_cursor_hook(["hook.py", "--cursor-hook-event", "beforeReadFile"]) == 2
    assert json.loads(capsys.readouterr().out)["permission"] == "deny"


@pytest.mark.parametrize("bridge_command", ["cursor-hook-frozen-managed", "cursor-hook-frozen"])
def test_frozen_cursor_launch_reads_the_managed_client_without_running_it(
    bridge_command: str, tmp_path: Path, native_hook_force: Path, cursor_hook_context: HarnessContext
) -> None:
    context = cursor_hook_context
    installed = install_native_cursor_fixture(context)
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

    def managed_launch(path: Path) -> list[str]:
        return [
            str(native_hook_force),
            bridge_command,
            sys.executable,
            "__guard-cursor-hook",
            str(path),
            "--cursor-hook-event",
            "beforeReadFile",
        ]

    bridge_env = {
        **env,
        "HOL_GUARD_CURSOR_FROZEN_CWD": str(context.home_dir),
        "HOL_GUARD_CURSOR_FROZEN_BUDGET_MS": "50",
    }
    with subprocess.Popen(
        managed_launch(script),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=bridge_env,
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

    def check_refusal(path: Path) -> None:
        # Keep stdin open to distinguish path refusal from an input timeout.
        with subprocess.Popen(
            managed_launch(path), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=bridge_env
        ) as child:
            try:
                assert child.wait(timeout=5) == 3
                assert child.stdout is not None and child.stdout.read() == b""
            finally:
                if child.poll() is None:
                    child.kill()

    check_refusal(unmanaged)
    if os.name != "nt":
        script.unlink()
        try:
            script.symlink_to(unmanaged)
            check_refusal(script)
        finally:
            script.unlink(missing_ok=True)
            script.write_bytes(unmanaged.read_bytes())
        recovered = run(script)
        assert recovered.returncode == 2, recovered.stderr
        assert json.loads(recovered.stdout) == answer


@pytest.mark.parametrize(
    "linked_hooks",
    [False, pytest.param(True, marks=pytest.mark.skipif(os.name == "nt", reason="POSIX symlink"))],
    ids=["regular", "linked-hooks"],
)
def test_cursor_install_launches_a_data_only_descriptor(
    cursor_hook_context: HarnessContext,
    native_hook_force: Path,
    monkeypatch: pytest.MonkeyPatch,
    linked_hooks: bool,
) -> None:
    monkeypatch.delenv("HOL_GUARD_CURSOR_HOOK_BRIDGE")
    context = cursor_hook_context
    if linked_hooks:
        target = context.home_dir / "cursor-hooks"
        target.mkdir()
        hooks_dir = context.home_dir / ".cursor" / "hooks"
        hooks_dir.parent.mkdir()
        hooks_dir.symlink_to(target, target_is_directory=True)
    installed = install_native_cursor_fixture(context)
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
    if linked_hooks:
        assert str(path) in command
        assert path.parent.is_symlink()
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

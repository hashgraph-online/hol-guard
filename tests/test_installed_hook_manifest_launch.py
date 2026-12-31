"""Compare installed adapter launches with the explicit manifest protocol."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_harness_client as adapter
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.store import GuardStore

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires an installed runtime",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
    pytest.mark.native_mcp_relay,
]


@pytest.mark.native_launcher_unpinned
@pytest.mark.skipif(os.name != "posix", reason="Windows uses job handles")
def test_installed_reaped_launcher_waits_for_last_member(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_launcher_transport import inspect_reaped_sessions

    # The launcher exits first. Its child must survive the inspection and
    # finish its own work before the next launch can clear the session.
    worker = """
import pathlib, time
root = pathlib.Path.cwd()
(root / "ready").touch()
end = time.monotonic() + 20
while not (root / "release").exists() and time.monotonic() < end:
    time.sleep(0.02)
(root / "finished").touch()
"""
    parent = f"import subprocess, sys; subprocess.Popen([sys.executable, '-I', '-c', {worker!r}])"
    with subprocess.Popen(
        [sys.executable, "-I", "-c", parent],
        cwd=tmp_path,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as leader:
        assert leader.wait(timeout=5) == 0
        deadline = time.monotonic() + 10
        try:
            while not (tmp_path / "ready").exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert (tmp_path / "ready").exists()
            assert inspect_reaped_sessions([leader.pid], deadline) == {"ended_sessions": []}
        finally:
            (tmp_path / "release").touch()
        while time.monotonic() < deadline:
            if inspect_reaped_sessions([leader.pid], deadline) == {"ended_sessions": [leader.pid]}:
                break
            time.sleep(0.05)
        else:
            pytest.fail("the empty session stayed quarantined")
        assert (tmp_path / "finished").exists()


def test_installed_contained_command_reaches_the_pinned_cli(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_caller

    root = Path(native_caller.__file__).resolve().parents[2]
    assert root.is_relative_to(Path(sys.prefix).resolve())
    assert not Path(native_caller.__file__).with_name("contained_sink_command.py").exists()
    with pytest.raises(RuntimeError, match="native runtime is unavailable"):
        native_caller.contained_sink_command_prefix(package_root=tmp_path, deadline=time.monotonic() - 1)
    recovered = native_caller.contained_sink_command_prefix(package_root=tmp_path)
    assert repr(tmp_path.resolve().as_posix()) in recovered[3]
    prefix = native_caller.contained_sink_command_prefix()
    assert prefix[:3] == (sys.executable, "-I", "-c")
    assert repr(root.as_posix()) in prefix[3]
    result = subprocess.run(
        [*prefix, "guard", "execute-contained-test", "--help"],
        cwd=tmp_path,
        env={
            **os.environ,
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "HOL_GUARD_HOME": str(tmp_path / "guard"),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert "--request-file" in result.stdout and "--request-sha256" in result.stdout


def test_installed_launch_preserves_manifest_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, guard = tmp_path / "home", tmp_path / "guard"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    GuardStore(guard, allow_system_keyring=False)
    try:
        context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
        config = adapter.codex_paths(context).config
        assert config.is_relative_to(home)
        config.parent.mkdir(parents=True, exist_ok=True)
        target = home / "target.toml"
        for linked in (False, True):
            if linked:
                if os.name == "nt":
                    # Creating symlinks can require elevated privileges on Windows.
                    break
                target.write_text("", encoding="utf-8")
                config.symlink_to(target)
            for current in (False, True):
                fields = adapter._launch_fields(context, home_is_current=current)
                if os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") == "current":
                    assert "manifest_path" not in fields
                runtime_home = Path(str(fields["runtime_guard_home"]))
                expected = adapter._legacy_paths(runtime_home, target if linked else config)["manifest_path"]
                explicit = {**fields, "manifest_path": expected}
                assert adapter._codex("argv", context, **fields) == adapter._codex("argv", context, **explicit)
    finally:
        close_native_residents(guard)


def test_installed_repair_uses_the_installation_owner(live_hook_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.codex_hook_file_integrity import hook_validation_deadline
    from codex_plugin_scanner.guard.codex_hook_repair_request import prepare_review
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home
    from codex_plugin_scanner.guard.runtime_transition import inverse_recovery_budget
    from tests.codex_hook_paths_support import hook_manifest_path
    from tests.harness_ops_support import install

    home = live_hook_root / "home"
    guard = home / ".hol-guard"
    config = home / ".codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text("[features]\nhooks = true\n", encoding="utf-8")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    selected = os.environ["HOL_GUARD_NATIVE_BINARY"]
    context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
    try:
        with bound_context_digest_home(guard):
            install("codex", context)
            manifest = hook_manifest_path(guard, config)
            expected = manifest.read_bytes()
            installed_config = config.read_bytes()
            manifest.unlink()
            deadline = time.monotonic() + 60
            with inverse_recovery_budget(deadline), hook_validation_deadline(deadline):
                plan = prepare_review(context, inverse=False, workspace=home.resolve(), deadline_monotonic=deadline)
            (bridge,) = (item for item in json.loads(expected)["packaged_files"] if item["role"] == "bridge")
            assert plan.native_runtime is not None
            assert plan.native_runtime.path == Path(bridge["path"])
            assert plan.native_runtime.sha256 == bridge["sha256"]
            assert plan.manifest_change.before is None
            assert plan.manifest_change.after == expected
            assert not manifest.exists()
            assert config.read_bytes() == installed_config
            assert os.environ["HOL_GUARD_NATIVE_BINARY"] == selected
    finally:
        close_native_residents(guard)


def test_auto_mode_does_not_save_an_ignored_binary_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home
    from codex_plugin_scanner.guard.native_harness_install_ops import install, uninstall
    from codex_plugin_scanner.guard.native_owned import owner_request
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    home, guard = tmp_path / "home", tmp_path / "guard"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    monkeypatch.setenv("HOL_GUARD_NATIVE", "auto")
    ignored = str(home / "old-runtime")
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", ignored)
    packaged = native_runtime_status()
    assert packaged.manifest and packaged.identity
    config = home / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text("[features]\nhooks = true\n", encoding="utf-8")
    try:
        context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
        with bound_context_digest_home(guard):
            install("codex", context, owner=owner_request(guard, actor="adapter.codex.adapter_install"))
            saved = config.read_text(encoding="utf-8")
            assert ignored not in saved
            groups = tomllib.loads(saved)["hooks"]
            for event in ("PreToolUse", "PermissionRequest", "UserPromptSubmit", "PostToolUse", "SessionStart"):
                (entry,) = groups[event]
                (handler,) = entry["hooks"]
                assert handler["env"]["HOL_GUARD_NATIVE_BINARY"] == str(packaged.identity.path)
                assert str(packaged.identity.path) in handler["command"]
            uninstall("codex", context, owner=owner_request(guard, actor="adapter.codex.adapter_uninstall"))
            restored = config.read_text(encoding="utf-8")
            assert "hooks = true" in restored and "HOL_GUARD_NATIVE_BINARY" not in restored
        assert os.environ["HOL_GUARD_NATIVE_BINARY"] == ignored
    finally:
        close_native_residents(guard)


@pytest.mark.skipif(
    os.name != "posix" or os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "previous",
    reason="requires the previous Unix command catalog",
)
def test_mismatched_catalog_refuses_before_review_and_auto_recovers(live_hook_root: Path, native_hook_force: Path):
    home = live_hook_root / "catalog"
    home.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "HOL_GUARD_HOME": str(home / ".hol-guard"),
        "HOL_GUARD_TEST_KEYRING_FILE": str(home / "fixture.json"),
        "HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY": "1",
    }
    # The first client cannot publish the installed command controls. Retry
    # in the same home without a pin. Never execute the tool being reviewed.
    program = """
import sys, time
from pathlib import Path
from codex_plugin_scanner.guard.config import update_guard_settings
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.live_process_identity import (
    CODEX_BROWSER_WAIT_PROCESS_KEY, CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY, current_process_identity
)
from codex_plugin_scanner.guard.native_command_control_binding import load_native_command_program_metadata
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore

home = Path.home()
workspace = home / "workspace"
scratch = workspace / "scratch"
scratch.mkdir(parents=True, exist_ok=True)
store = GuardStore(home / ".hol-guard")
prior = sys.argv[1] == "previous"
status = native_runtime_status()
assert status.compatible and status.identity and status.capabilities
assert (status.identity.path.resolve() == Path(sys.argv[2]).resolve()) == prior
metadata = load_native_command_program_metadata()
assert (metadata.catalog_digest != status.capabilities.catalog_digest) == prior
if prior:
    update_guard_settings(store.guard_home, {"blocked_request_mode": "ask"})
worker = HookWorker(store=store, workspace=workspace)
try:
    reply = worker.review_http_payload(
        payload={
            "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "call-first",
            "tool_input": {"command": f"rm -rf {scratch}"}, "cwd": str(workspace),
            CODEX_BROWSER_WAIT_PROCESS_KEY: current_process_identity(),
            CODEX_BROWSER_WAIT_TIMEOUT_SECONDS_KEY: 120, "guard_remaining_ms": 60000,
        },
        params={}, default_harness="codex", home_dir=home, guard_home=store.guard_home,
        workspace=workspace, deadline=time.monotonic() + (6 if prior else 30),
    )
    assert reply["policy_action"] == ("block" if prior else "review"), reply
    if prior:
        assert reply["reason_code"] == "native_pre_tool_unavailable"
    assert len(store.list_approval_requests(limit=2)) == (0 if prior else 1)
    assert scratch.is_dir()
finally:
    worker.close()
    close_native_residents(store.guard_home)
"""
    for selection in ("previous", "auto"):
        selected = dict(env)
        if selection == "previous":
            selected.update(HOL_GUARD_NATIVE="force", HOL_GUARD_NATIVE_BINARY=str(native_hook_force))
        subprocess.run(
            [sys.executable, "-I", "-c", program, selection, str(native_hook_force)],
            cwd=home,
            env=selected,
            check=True,
            timeout=70,
        )


@pytest.mark.skipif(os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") != "previous", reason="requires previous resident")
def test_current_shim_install_after_previous_resident_started(live_hook_root: Path, native_hook_force: Path) -> None:
    home = live_hook_root / "launcher home"
    home.mkdir()
    guard = home / ".hol-guard"
    env = {
        **{key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if key in os.environ},
        "HOME": str(home),
        "USERPROFILE": str(home),
        "HOL_GUARD_HOME": str(guard),
        "HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY": "1",
    }
    # Keep the previous client open while a new process selects the installed
    # renderer. Older residents reject the context.v1 launcher environment.
    script = """
import sys
from pathlib import Path
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_context import bound_context_digest_home
from codex_plugin_scanner.guard.native_harness_client import run_op
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.shims import install_guard_shim

home = Path.home()
guard = home / ".hol-guard"
context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
try:
    with bound_context_digest_home(guard):
        status = native_runtime_status()
        assert status.identity
        if sys.argv[1] == "previous":
            assert str(status.identity.path) == sys.argv[2]
            assert run_op("claude-code", "argv", context, which="session_start")["argv"][0] == sys.argv[2]
            (home / "ready").touch()
            input()
        else:
            assert status.manifest and str(status.identity.path) != sys.argv[2]
            manifest = install_guard_shim("cline", context)
            assert Path(manifest["shim_path"]) == guard / "bin" / "guard-cline"
finally:
    close_native_residents(guard)
"""
    previous = str(native_hook_force)
    command = [sys.executable, "-I", "-c", script]
    with subprocess.Popen(
        [*command, "previous", previous],
        cwd=home,
        env={**env, "HOL_GUARD_NATIVE": "force", "HOL_GUARD_NATIVE_BINARY": previous},
        stdin=subprocess.PIPE,
    ) as client:
        try:
            deadline = time.monotonic() + 30
            while not (home / "ready").exists():
                assert client.poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
            subprocess.run([*command, "current", previous], cwd=home, env=env, timeout=60, check=True)
            assert (guard / "bin" / "guard-cline").stat().st_size > 0
        finally:
            client.communicate(b"\\n", timeout=30)
    assert client.returncode == 0


def test_refresh_uses_the_packaged_renderer_after_a_previous_resident_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX session launcher")

    from codex_plugin_scanner.guard.claude_hook_entry import refresh_claude_hooks
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home
    from codex_plugin_scanner.guard.native_harness_client import run_op
    from codex_plugin_scanner.guard.native_runtime import native_bundled_helper_status, native_runtime_status

    home = tmp_path / "home with spaces"
    guard = home / ".hol-guard"
    path = home / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    context = HarnessContext(home_dir=home, guard_home=guard, workspace_dir=None)
    selected = native_runtime_status()
    packaged = native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert selected.identity and packaged.identity and packaged.manifest
    expected_build = f"{packaged.manifest.package_version}+{packaged.manifest.source_sha}"
    if os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") == "previous":
        assert selected.identity.path != packaged.identity.path
    try:
        with bound_context_digest_home(guard):
            stale = list(run_op("claude-code", "argv", context, which="session_start")["argv"])
            assert stale[0] == str(selected.identity.path) and stale[2] == "session-start"
            stale[4] = json.dumps({**json.loads(stale[4]), "runtime_build": "0.0.0+stale"})
            user = {"type": "command", "command": "echo mine"}
            old = {"type": "command", "command": stale[0], "args": stale[1:], "timeout": 10}
            groups = [{"matcher": "startup", "hooks": [user]}, {"hooks": [old]}]
            path.write_text(json.dumps({"hooks": {"SessionStart": groups}}), encoding="utf-8")
            for _ in range(2):
                refresh_claude_hooks(home_dir=home, workspace_dir=None, guard_home=guard)
                entries = json.loads(path.read_text(encoding="utf-8"))["hooks"]["SessionStart"]
                handlers = [hook for entry in entries for hook in entry["hooks"]]
                assert handlers.count(user) == 1
                lanes = [hook for hook in handlers if hook.get("args", [])[1:2] == ["session-start"]]
                assert len(lanes) == 4
                for lane in lanes:
                    assert lane["command"] == str(packaged.identity.path)
                    assert json.loads(lane["args"][3])["runtime_build"] == expected_build
    finally:
        close_native_residents(guard)

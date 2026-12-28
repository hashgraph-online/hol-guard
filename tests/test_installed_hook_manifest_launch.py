"""Compare installed adapter launches with the explicit manifest protocol."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_harness_client as adapter
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
        reason="requires an installed runtime",
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
    pytest.mark.native_mcp_relay,
]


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

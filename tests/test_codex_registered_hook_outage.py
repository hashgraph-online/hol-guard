"""The hook command Codex is given stops the call when Guard's runtime cannot answer.

Runs the registered command itself, so an installed wheel proves its own bytes.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.codex_harness_client import _hook_registration
from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.codex_hook_line_support import registered_hook_tokens

_EVENTS = ("PreToolUse", "PermissionRequest")


def _tokens(home: Path, event: str) -> list[str]:
    context = HarnessContext(home_dir=home, workspace_dir=None, guard_home=home / ".hol-guard")
    groups = json.loads(_hook_registration(context).groups)
    return registered_hook_tokens(str(groups[event]["hooks"][0]["command"]))


if os.name == "nt":

    @pytest.mark.parametrize("event", _EVENTS)
    def test_windows_starts_the_batch_guard(tmp_path: Path, event: str) -> None:
        # The runtime's own Windows tests run the batch file through each shell.
        tokens = _tokens(tmp_path, event)
        assert Path(tokens[0]) == tmp_path / ".hol-guard" / "native-runtime" / "codex-hook-guard-v1.cmd"
        assert tokens[2] == "codex-hook-bridge"

else:

    def _run(tokens: list[str], home: Path, event: str) -> subprocess.CompletedProcess[str]:
        hook = {
            "hook_event_name": event,
            "session_id": "outage",
            "cwd": str(home),
            "tool_name": "Bash",
            "tool_input": {"command": "touch made-by-the-call"},
        }
        return subprocess.run(
            ["/bin/sh", "-lc", shlex.join(tokens)],
            input=json.dumps(hook),
            env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def _broken(tokens: list[str], home: Path, ending: str) -> list[str]:
        stand_in = home / "guard runtime"
        if ending != "missing":
            body = {
                "killed": "cat >/dev/null; kill -KILL $$",
                "cut-off": "printf '{\"hookSpecificOutput\":'; kill -KILL $$",
                "silent": "exit 0",
                "not-executable": "printf '{}'",
            }[ending]
            stand_in.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            stand_in.chmod(0o600 if ending == "not-executable" else 0o700)
        return [*tokens[:6], str(stand_in), *tokens[7:]]

    @pytest.mark.parametrize("event", _EVENTS)
    @pytest.mark.parametrize("ending", ["missing", "not-executable", "killed", "cut-off", "silent"])
    def test_a_runtime_that_cannot_answer_stops_the_call(tmp_path: Path, event: str, ending: str) -> None:
        result = _run(_broken(_tokens(tmp_path, event), tmp_path, ending), tmp_path, event)

        assert result.returncode == 2, result
        assert result.stdout == ""
        assert "hol-guard install codex" in result.stderr
        assert str(tmp_path / ".codex" / "config.toml") in result.stderr

    @pytest.mark.parametrize(("watch_age", "code"), [(0, 0), (3600, 2)])
    def test_only_a_current_watch_file_lets_the_call_go_on(tmp_path: Path, watch_age: int, code: int) -> None:
        tokens = _broken(_tokens(tmp_path, "PreToolUse"), tmp_path, "missing")
        watch = Path(tokens[4])
        watch.parent.mkdir(parents=True)
        (watch.parent / "policy-snapshot-v3.json").write_text("{}", encoding="utf-8")
        watch.write_text("watch 0\n", encoding="utf-8")
        written = time.time() - watch_age
        os.utime(watch, (written, written))
        if not watch_age:
            os.utime(watch.parent / "policy-snapshot-v3.json", (written - 60, written - 60))

        assert _run(tokens, tmp_path, "PreToolUse").returncode == code

    def test_the_shipped_runtime_answers_through_the_registered_command(tmp_path: Path) -> None:
        tokens = _tokens(tmp_path, "PreToolUse")
        config = json.loads(tokens[-1])
        # No daemon answers here, and none may be started from a test.
        config["start_command"] = ["/usr/bin/false"]
        result = _run([*tokens[:-1], json.dumps(config)], tmp_path, "PreToolUse")

        assert result.returncode == 0, result
        assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"

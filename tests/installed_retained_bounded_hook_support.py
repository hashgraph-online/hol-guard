"""Stored 3.62/3.63 hook launcher proof using a synthetic loopback daemon."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from zipfile import ZipFile

import codex_plugin_scanner
from codex_plugin_scanner.guard.native_daemon_manage import write_guard_daemon_state
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from tests.codex_daemon_hook_bridge_fixtures import _DaemonHandler

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"

# The two literal import/call fragments are from v3.62.0's persisted
# OpenCode/Pi/OMP launchers and v3.63.0's persisted OpenCode launcher.
# Re-rendering a current launcher would not exercise this upgrade path.
_RETAINED_MAIN = (
    "from codex_plugin_scanner.guard.bounded_cli_hook_bridge import main_from_argv;"
    "raise SystemExit(main_from_argv([json.dumps(config)]))"
)
_RETAINED_OPENCODE = (
    "from codex_plugin_scanner.guard.bounded_cli_hook_bridge import forward_native;"
    "sys.exit(forward_native([sys.executable,str(root)],"
    "'bounded-hook-bridge-opencode-forward-v1','--opencode-forward',25))"
)
_RETAINED_TRACE = """
import json, os, subprocess, sys
from pathlib import Path
import codex_plugin_scanner
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
root = Path(sys.argv[3])  # Synthetic recovery-only root; alias import is from the installed wheel.
config = json.loads(sys.argv[1])
marker = Path(sys.argv[2])
pinned = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
status = native_runtime_status()
assert status.available and status.compatible and status.identity.path == pinned
original = subprocess.run

def observed(args, *a, **kw):
    if len(args) > 1 and args[1] == "bounded-hook-bridge":
        assert Path(args[0]).resolve(strict=True) == pinned
        assert not marker.exists()
        mode = args[2] if args[2].startswith("--") else "positional"
        marker.write_text(json.dumps([str(pinned), mode]), encoding="utf-8")
        budget = config.get("timeout_seconds", 25)
        assert set(kw) == {"timeout", "check"} and kw["check"] is False
        assert 2 < kw["timeout"] <= budget + 2
        if mode == "positional":
            assert len(args) == 3
            budgeted = json.loads(args[2])
            assert 0 < budgeted.pop("timeout_seconds") <= budget
            assert budgeted == {key: value for key, value in config.items() if key != "timeout_seconds"}
        else:
            assert 0 <= int(args[3]) < budget * 1_000_000_000
            if mode == "--forward":
                assert len(args) == 5 and json.loads(args[4]) == config
            else:
                assert mode == "--opencode-forward" and args[4:] == [sys.executable, str(root)]
        result = original(args, *a, **kw)
        assert native_runtime_status().identity == status.identity
        return result
    return original(args, *a, **kw)

subprocess.run = observed
"""


def check_retained_bounded_hook_entrypoints(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_fail_closed import CLI_FAILURE_DELIVERY

    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/bounded_cli_hook_bridge.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/bounded_cli_hook_bridge.py"
        )
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    pinned = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert status.identity.path == pinned
    current = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "current"
    features = set(status.capabilities.features)
    assert ("bounded-hook-bridge-forward-v1" in features) is current
    assert ("bounded-hook-bridge-opencode-forward-v1" in features) is current
    if current:
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
    else:
        assert status.capabilities.build_sha == _PREVIOUS_SOURCE

    # Only fixture paths and runtime identity enter the child. The deliberately
    # relative Guard home and empty OpenCode arguments are denied by native
    # launch parsing before a daemon can start or any real data can be read.
    env = {
        name: os.environ[name]
        for name in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL")
        if name in os.environ
    }
    env.update(
        {
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "XDG_CONFIG_HOME": str(tmp_path),
            "APPDATA": str(tmp_path),
            "LOCALAPPDATA": str(tmp_path),
            "TEMP": str(tmp_path),
            "TMP": str(tmp_path),
            "HOL_GUARD_NATIVE": "force",
            "HOL_GUARD_NATIVE_BINARY": str(pinned),
            "HOL_GUARD_HOOK_ARGV": "[]",
        }
    )

    # A delivery failure must never start a real service or touch a keyring.
    # The old OpenCode literal passes the root argument verbatim. This root
    # is used only for its recovery command, not the installed alias import.
    recovery_root = tmp_path / "recovery-root"
    trap = recovery_root / "codex_plugin_scanner" / "guard"
    trap.mkdir(parents=True)
    for package_init in (trap.parent / "__init__.py", trap / "__init__.py"):
        package_init.touch()
    recovery_marker = tmp_path / "unexpected-recovery"
    (trap / "native_daemon_manage.py").write_text(
        "from pathlib import Path\n"
        "def schedule_guard_daemon_recovery(*args, **kwargs):\n"
        f"    Path({str(recovery_marker)!r}).touch()\n"
        "    raise RuntimeError('unexpected synthetic recovery')\n",
        encoding="utf-8",
    )

    def launch(
        script: str,
        config: dict[str, object],
        marker: Path,
        *,
        payload: bytes = b"{}",
        hook_argv: list[str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                _RETAINED_TRACE + script,
                json.dumps(config),
                str(marker),
                str(recovery_root),
            ],
            cwd=tmp_path,
            env={**env, "HOL_GUARD_HOOK_ARGV": json.dumps(hook_argv or [])},
            input=payload,
            capture_output=True,
            timeout=40,
            check=False,
        )

    for harness, budget in (("opencode", 25), ("pi", 0.75), ("omp", 0.75)):
        config: dict[str, object] = {
            "python_executable": sys.executable,
            "package_root": str(package.parent),
            "guard_home": "relative-guard",
            "cli_args": [],
            "harness": harness,
            "timeout_seconds": budget,
        }
        marker = tmp_path / f"{harness}.json"
        result = launch(_RETAINED_MAIN, config, marker)
        mode = "--forward" if current else "positional"
        assert json.loads(marker.read_text(encoding="utf-8")) == [str(pinned), mode], result.stderr
        direct = subprocess.run(
            [
                str(pinned),
                "bounded-hook-bridge",
                *(["--forward", "0"] if current else []),
                json.dumps(config),
            ],
            cwd=tmp_path,
            env=env,
            input=b"{}",
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert (result.returncode, result.stdout) == (direct.returncode, direct.stdout)
        assert b"ModuleNotFoundError" not in result.stderr

    marker = tmp_path / "opencode-forward.json"
    result = launch(_RETAINED_OPENCODE, {}, marker)
    # The older binary lacks OpenCode's new forwarding wire. Keep its selected
    # identity and refusal rather than silently dispatching through another one.
    assert result.returncode == 2 and not result.stdout
    if current:
        assert json.loads(marker.read_text(encoding="utf-8")) == [str(pinned), "--opencode-forward"]
        assert b"invalid or expired hook launch" in result.stderr
    else:
        assert not marker.exists()
        assert CLI_FAILURE_DELIVERY["runtime_missing"].encode() in result.stderr
    assert b"ModuleNotFoundError" not in result.stderr

    # Same loopback mock used by test_opencode_native_bridge, with a single
    # authenticated hook counted for each unchanged historical call fragment.
    # No agent command runs: the fixture daemon returns a synthetic allow.
    cases: list[tuple[str, float, str, str]] = [
        ("opencode", 25, _RETAINED_MAIN, "--forward" if current else "positional"),
        ("pi", 0.75, _RETAINED_MAIN, "--forward" if current else "positional"),
        ("omp", 0.75, _RETAINED_MAIN, "--forward" if current else "positional"),
    ]
    if current:
        cases.append(("opencode", 25, _RETAINED_OPENCODE, "--opencode-forward"))
    for harness, budget, script, mode in cases:
        home = tmp_path / f"valid-{harness}-{mode.removeprefix('--')}"
        if os.name == "nt":
            # A runner's temporary directory may grant access to other users.
            # Apply the same private ACL as the store before creating children.
            from codex_plugin_scanner.guard.native_policy_snapshot_windows_atomic import (
                _windows_ensure_private_directory,
            )

            _windows_ensure_private_directory(home)
        workspace = home / "space é"
        workspace.mkdir(parents=True)
        argv = [
            "guard",
            "hook",
            "--guard-home",
            str(home),
            "--harness",
            harness,
            "--workspace",
            str(workspace),
            "--json",
        ]
        config: dict[str, object] = {
            "python_executable": sys.executable,
            "package_root": str(package.parent),
            "guard_home": str(home),
            "cli_args": argv,
            "harness": harness,
            "timeout_seconds": budget,
            "start_command": [],
        }

        class Handler(_DaemonHandler):
            response_body = b'{"policy_action":"allow","decision":"allow"}'
            paths: ClassVar[list[str]] = []

            def do_POST(self) -> None:  # noqa: N802 - HTTP handler method
                type(self).paths.append(self.path)
                super().do_POST()

        marker = home / "dispatch.json"
        payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "ls"}}
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as daemon:
            write_guard_daemon_state(home, daemon.server_port, Handler.auth_token, pid=os.getpid())
            thread = threading.Thread(target=daemon.serve_forever, daemon=True)
            thread.start()
            try:
                allowed = launch(script, config, marker, payload=json.dumps(payload).encode(), hook_argv=argv)
            finally:
                daemon.shutdown()
                thread.join(timeout=5)
        assert allowed.returncode == 0, (harness, mode, Handler.paths, allowed.stdout, allowed.stderr)
        assert json.loads(allowed.stdout)["decision"] == "allow"
        assert json.loads(marker.read_text(encoding="utf-8")) == [str(pinned), mode]
        assert Handler.paths == [f"/v1/hooks/{harness}"]
        assert Handler.captured_guard_token == Handler.auth_token
        assert Handler.captured_hook_body is not None
        assert json.loads(Handler.captured_hook_body)["tool_input"] == payload["tool_input"]
        assert not recovery_marker.exists()

"""The hand-off from ``daemon --serve`` to the native daemon process."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli import daemon_serve as native_serve


def test_native_serve_is_the_default_unless_opted_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    called: list[object] = []
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_bridge.native_hook_bridge_executable",
        lambda *args, **kwargs: called.append(args) or tmp_path / "runtime",
    )
    monkeypatch.setenv(native_serve.NATIVE_SERVE_ENV, "0")
    assert native_serve.native_serve_executable(tmp_path) is None
    assert called == []

    monkeypatch.delenv(native_serve.NATIVE_SERVE_ENV, raising=False)
    expected = tmp_path / "runtime" if os.name == "posix" else None
    assert native_serve.native_serve_executable(tmp_path) == expected


def test_launch_configuration_names_the_daemon_and_its_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    nonce = "ab" * 32
    monkeypatch.setenv("HOL_GUARD_DAEMON_LAUNCH_NONCE", nonce)

    config = native_serve.launch_configuration(tmp_path, 5474, user_home=tmp_path / "home")

    assert config["schema"] == native_serve.LAUNCH_SCHEMA
    assert config["guard_home"] == os.path.abspath(tmp_path)
    assert config["port"] == 5474
    assert config["store_path"] == os.path.join(os.path.abspath(tmp_path), "guard.db")
    assert config["source"] == "default"
    assert config["launch_nonce"] == nonce
    assert config["user_home"] == str(tmp_path / "home")
    assert isinstance(config["cli_command"], list) and config["cli_command"]
    state = config["state"]
    assert isinstance(state, dict)
    assert state["compatibility_version"] == 2
    assert {"package_version", "executable", "source_root", "runtime_fingerprint"} <= set(state)


def test_launch_configuration_drops_a_malformed_nonce(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOL_GUARD_DAEMON_LAUNCH_NONCE", "short")

    assert "launch_nonce" not in native_serve.launch_configuration(tmp_path, 0)


@pytest.mark.skipif(os.name != "posix", reason="the native daemon serves POSIX hosts")
def test_exec_hands_the_launch_line_to_the_runtime_on_stdin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    runtime = tmp_path / "hol-guard-runtime"
    monkeypatch.setattr(native_serve, "native_serve_executable", lambda guard_home: runtime)
    saved_stdin = os.dup(0)
    seen: dict[str, object] = {}

    def fake_execv(path: str, argv: list[str]) -> None:
        seen["path"] = path
        seen["argv"] = argv
        seen["line"] = os.read(0, 1 << 16)

    monkeypatch.setattr(native_serve.os, "execv", fake_execv)
    try:
        native_serve.exec_native_daemon(tmp_path, 5474)
    finally:
        os.dup2(saved_stdin, 0)
        os.close(saved_stdin)

    assert seen["path"] == str(runtime)
    assert seen["argv"] == [
        str(runtime),
        "daemon-serve",
        "--guard-home",
        os.path.abspath(tmp_path),
        "--port",
        "5474",
    ]
    line = seen["line"]
    assert isinstance(line, bytes) and line.endswith(b"\n")
    assert json.loads(line)["port"] == 5474


def test_windows_launcher_hands_the_line_over_and_returns_the_daemon_exit() -> None:
    from codex_plugin_scanner.guard.cli.daemon_serve import _run_native_daemon

    child = "import sys\nline = sys.stdin.readline()\nsys.exit(7 if line == '{\"x\":1}\\n' else 1)"
    assert _run_native_daemon([sys.executable, "-c", child], b'{"x":1}\n') == 7


@pytest.mark.skipif(os.name != "posix", reason="uses the POSIX daemon lifecycle")
def test_daemon_starts_a_cold_evidence_writer_without_a_library_callback() -> None:
    from ci.native_runtime.probe_native_default_auto import _native_state_files, _stop_native_runtime
    from codex_plugin_scanner.guard.native_context import ensure_resident_prerequisite
    from codex_plugin_scanner.guard.store import GuardStore

    binary = os.environ.get("HOL_GUARD_NATIVE_BINARY")
    if not binary or not Path(binary).is_file():
        pytest.skip("requires a native runtime binary")
    runtime = Path(binary).resolve()
    with tempfile.TemporaryDirectory(prefix="guard-evidence-", dir="/tmp") as directory:
        home = Path(directory).resolve()
        store = GuardStore(home, prime_policy_integrity=False)
        assert ensure_resident_prerequisite(home, store=store)
        assert not _native_state_files(home)
        effect = {
            "hook_evidence": {
                "method": "submit_post_tool_activity",
                "fields": {
                    "harness": "claude-code",
                    "event": "PostToolUseFailure",
                    "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
                },
            },
        }
        fallback = home / "library-fallback"
        library = """
import json, sys
from pathlib import Path

warm = json.loads(sys.stdin.readline())
assert warm["call"] == "hook.warm"
print(sys.argv[1], flush=True)
print(json.dumps({"id": warm["id"], "ok": None}), flush=True)
for line in sys.stdin:
    Path(sys.argv[2]).write_text(json.loads(line)["call"])
"""
        config = {
            "schema": native_serve.LAUNCH_SCHEMA,
            "guard_home": str(home),
            "user_home": str(home),
            "port": 0,
            "store_path": str(home / "guard.db"),
            "source": "daemon",
            "busy_timeout_ms": 5000,
            "state": {"compatibility_version": 2, "package_version": "9.9.9"},
            "cli_command": [
                sys.executable,
                "-c",
                library,
                json.dumps(effect, separators=(",", ":")),
                str(fallback),
            ],
        }
        with subprocess.Popen(
            [runtime, "daemon-serve", "--guard-home", home, "--port", "0"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
        ) as daemon:
            assert daemon.stdin is not None
            try:
                daemon.stdin.write(json.dumps(config).encode() + b"\n")
                daemon.stdin.flush()
                deadline = time.monotonic() + 15
                with sqlite3.connect(home / "guard.db") as connection:
                    while not (rows := connection.execute("SELECT hook_phase FROM command_activity").fetchall()):
                        assert not fallback.exists(), fallback.read_text() if fallback.exists() else ""
                        assert daemon.poll() is None
                        assert time.monotonic() < deadline, "cold writer did not persist the evidence"
                        time.sleep(0.025)
                assert rows == [("post_failure",)]
                assert len(_native_state_files(home)) == 1
                assert not fallback.exists()
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)
                finally:
                    _stop_native_runtime(runtime, home)

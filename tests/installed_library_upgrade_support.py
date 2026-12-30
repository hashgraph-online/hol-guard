"""Exercise historical daemon headers through the installed Rust library relay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from codex_plugin_scanner.guard.contracts.evidence import EVIDENCE_DELIVERY
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import native_bundled_helper_status
from codex_plugin_scanner.guard.store import GuardStore


def _check_relay(root: Path) -> None:
    runtime = native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert runtime.compatible and runtime.identity and runtime.manifest
    binary = str(runtime.identity.path)
    home = root / "relay"
    env = {**os.environ, "HOME": str(root), "USERPROFILE": str(root), "HOL_GUARD_HOME": str(home)}
    plan = subprocess.check_output(
        [binary, "hook-unavailable-event", "--stdin"],
        input=b'{"kind":"evidence_delivery_plan"}',
        env=env,
        timeout=20,
    )
    assert json.loads(plan) == EVIDENCE_DELIVERY
    argv = [
        binary,
        "hook-library-evidence-relay",
        "--guard-home",
        str(home),
        "--",
        sys.executable,
        "-I",
        "-c",
        "from codex_plugin_scanner.cli import main; raise SystemExit(main())",
    ]
    # Keep stdin open until each reply. EOF starts the relay's shutdown deadline.
    with (
        ThreadPoolExecutor(max_workers=1) as reader,
        subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=root) as relay,
    ):
        assert relay.stdin and relay.stdout
        try:
            for number, marker in enumerate((True, None, "fields-v1"), 1):
                header = {} if marker is None else {"accept_hook_evidence": True, "accept_edge_facts": marker}
                request = {
                    "id": number,
                    "expires_in_ms": 30000,
                    **header,
                    "call": "hook.review",
                    "args": {"runtime_harness": False, "accept_worker_failure": True, "remaining_seconds": 3},
                }
                relay.stdin.write(json.dumps(request, separators=(",", ":")).encode() + b"\n")
                relay.stdin.flush()
                reply = reader.submit(relay.stdout.readline).result(timeout=35)
                assert reply and json.loads(reply) == {"id": number, "ok": {"worker_failed": True}}
        finally:
            relay.stdin.close()
            try:
                relay.wait(timeout=10)
            except subprocess.TimeoutExpired:
                relay.kill()
                raise
        assert relay.returncode == 0


def check_library_upgrade(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_server_registry import SERVERS, SERVERS_LOCK
    from codex_plugin_scanner.guard.library_calls import run_library_call
    from codex_plugin_scanner.guard.native_daemon_manage import ensure_guard_daemon_auth_token

    _check_relay(tmp_path)
    home = tmp_path / "guard"
    GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
    ensure_guard_daemon_auth_token(home)

    def call(operation: str, **fields: object):
        args = {"home_dir": str(tmp_path), "harness": "cursor", "remaining_seconds": 3, **fields}
        request = json.dumps({"call": f"hook.{operation}", "args": args}).encode()
        response = run_library_call(home, request)
        result = response.get("ok")
        assert isinstance(result, dict), response
        return result

    try:
        for marker in (None, 1, "true", True):
            flags = {} if marker is None else {"accept_worker_failure": marker}
            answer = call("review", runtime_harness=False, payload={"accept_worker_failure": True}, **flags)
            if marker is True:
                assert answer == {"worker_failed": True}
            else:
                assert answer["fail_safe"]["reason_code"] == "daemon_worker_exception"
                answer["fail_safe"].clear()  # A caller cannot mutate the next reply.
        assert call("ready") == {"prepared": False}
        for _ in range(2):
            answer = call("prepare", workspace_preparation_version=2, workspace_convergence={"action": "refuse"})
            assert answer["fail_safe"]["reason_code"] == "native_policy_not_ready"
            assert "policy_failure" in answer["fail_safe"]
            answer["fail_safe"].clear()
    finally:
        with SERVERS_LOCK:
            server = SERVERS.pop(str(home), None)
        if server is not None:
            if "hook_worker" in vars(server):
                server.hook_worker.close()
            server.server_close()
        close_native_residents(home)

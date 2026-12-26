from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from http.client import HTTPResponse
from pathlib import Path
from typing import Protocol, cast

import pytest

from ci.guard_daemon_harness import GuardDaemonServer

pytestmark = pytest.mark.usefixtures("approval_questionnaire_mode")


class _DaemonInternals(Protocol):
    auth_token: str


def _daemon_internals(daemon: GuardDaemonServer) -> _DaemonInternals:
    return cast(_DaemonInternals, vars(daemon)["_server"])


def _decode_json_object(payload: str | bytes) -> dict[str, object]:
    loaded = cast(object, json.loads(payload))
    assert isinstance(loaded, dict)
    return cast(dict[str, object], loaded)


def _read_json_object(response: HTTPResponse) -> dict[str, object]:
    return _decode_json_object(response.read())


def _bun_executable() -> str | None:
    path_without_guard_shims = os.pathsep.join(
        entry for entry in os.environ.get("PATH", "").split(os.pathsep) if "package-shims" not in entry
    )
    unwrapped = shutil.which("bun", path=path_without_guard_shims)
    if unwrapped is not None:
        return unwrapped
    user_install = Path.home() / ".bun" / "bin" / "bun"
    if user_install.is_file():
        return str(user_install)
    return shutil.which("bun")


def _pi_hook_request(*, daemon: GuardDaemonServer, guard_home: str, call_id: str) -> urllib.request.Request:
    query = urllib.parse.urlencode({"guard-home": guard_home, "home": guard_home})
    return urllib.request.Request(
        f"http://127.0.0.1:{daemon.port}/v1/hooks/pi?{query}",
        data=json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_call_id": call_id,
                "tool_name": "read",
                "tool_input": {"path": "README.md"},
            }
        ).encode(),
        headers={"Content-Type": "application/json", "X-Guard-Token": _daemon_internals(daemon).auth_token},
        method="POST",
    )


def test_pi_hook_deadline_stays_inside_host_timeout() -> None:
    pi_hook_host_timeout_ms = 4_500

    from tests.pi_extension_template import constant

    for variant in ("active", "previous"):
        hook_timeout_ms = constant("GUARD_TIMEOUT_MS", variant=variant)
        assert pi_hook_host_timeout_ms > hook_timeout_ms
        assert (
            constant("GUARD_DAEMON_TIMEOUT_MS", variant=variant)
            + constant("GUARD_DAEMON_RECOVERY_TIMEOUT_MS", variant=variant)
            + constant("GUARD_DAEMON_RETRY_TIMEOUT_MS", variant=variant)
            + constant("GUARD_CLI_TIMEOUT_MS", variant=variant)
            + constant("GUARD_DEADLINE_RESERVE_MS", variant=variant)
            < hook_timeout_ms
        )


def test_omp_tool_hook_review_outlasts_a_loaded_host() -> None:
    """Oh My Pi tool hooks give the daemon more than the 3.1 s a Pi hook has.

    On a loaded host a tool review could take longer than 3.1 s; the daemon
    call aborted and the extension stopped the run. Oh My Pi waits 30 s for a
    tool_call handler, so its tool hooks get 8.5 s; plain Pi keeps its budget.
    """
    from tests.pi_extension_template import DUMMY_VALUES, constant, render

    omp = render("active", "omp", DUMMY_VALUES)
    pi = render("active", "pi", DUMMY_VALUES)
    assert "const GUARD_TOOL_HOOK_TIMEOUT_MS = 8500;" in omp
    assert "const GUARD_TOOL_HOOK_TIMEOUT_MS = GUARD_TIMEOUT_MS;" in pi
    tool_hook = "deadlineAt: hookDeadlineAt, daemonTimeoutMs: GUARD_TOOL_HOOK_DAEMON_MS }"
    assert omp.count(tool_hook) == 2
    assert "hookDeadlineAt = Math.min(Date.now(), setupDeadlineAt) + GUARD_TOOL_HOOK_TIMEOUT_MS" in omp
    assert "setupDeadlineAt" not in pi
    omp_host_timeout_ms = 30_000
    daemon_ms = 8500 - constant("GUARD_TIMEOUT_MS") + constant("GUARD_DAEMON_TIMEOUT_MS")
    assert daemon_ms > 2 * constant("GUARD_DAEMON_TIMEOUT_MS")
    assert "const setupDeadlineAt = Date.now() + 19_000;" in omp
    assert 19_000 + 8500 < omp_host_timeout_ms


def test_headless_prompt_review_outlasts_a_cold_first_prompt() -> None:
    """A headless prompt's daemon call is not cut off at the tool hook's 3.1 s.

    On a slow host the first prompt of a session met a cold resident, the
    daemon call aborted at GUARD_DAEMON_TIMEOUT_MS, and the extension stopped
    the run. before_agent_start has no host hook timeout, so the prompt review
    gets a longer deadline and the daemon the same tail as a tool hook.
    """
    from tests.pi_extension_template import DUMMY_VALUES, constant, render

    text = render("active", "omp", DUMMY_VALUES)
    review = "  const HEADLESS_PROMPT_REVIEW_MS = 15000;"
    assert review in text
    assert (
        "  const HEADLESS_PROMPT_DAEMON_MS = HEADLESS_PROMPT_REVIEW_MS - GUARD_TIMEOUT_MS + GUARD_DAEMON_TIMEOUT_MS;"
        in text
    )
    assert "daemonTimeoutMs: HEADLESS_PROMPT_DAEMON_MS }" in text
    daemon_ms = 15000 - constant("GUARD_TIMEOUT_MS") + constant("GUARD_DAEMON_TIMEOUT_MS")
    assert daemon_ms > 2 * constant("GUARD_DAEMON_TIMEOUT_MS")


@pytest.mark.skipif(_bun_executable() is None, reason="Bun is required to execute Pi cleanup helpers")
def test_pi_cli_cleanup_failure_settles_and_latches(tmp_path: Path) -> None:
    from tests.pi_extension_template import CLI_RUNTIME_HELPERS_SOURCE

    bun = _bun_executable()
    assert bun is not None
    script_path = tmp_path / "pi-cleanup-failure.ts"
    source = CLI_RUNTIME_HELPERS_SOURCE.replace("process.platform", "guardPlatform")
    _ = script_path.write_text(
        """
const guardPlatform = "win32";
const GUARD_TASKKILL_PATH: string | null = null;
const GUARD_TEXT_LIMIT_CHARS = 1_000;
const child = {
  pid: 123,
  exitCode: null,
  signalCode: null,
  stdout: undefined,
  stderr: undefined,
  stdin: { once: () => {}, end: () => {} },
  once: () => {},
  kill: () => { throw new Error("kill refused"); },
};
const spawn = () => child;
"""
        + source
        + """
const startedAt = performance.now();
const first = await runGuardCliCommand("guard", [], "", 1);
const recoveryAllowed = await recoverGuardDaemon(1, "transport-failure");
console.log(JSON.stringify({
  elapsedMs: performance.now() - startedAt,
  code: first.error?.code,
  recoveryAllowed,
}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [bun, str(script_path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    payload = _decode_json_object(completed.stdout)

    assert payload["code"] == "ECONTAINMENT"
    assert payload["recoveryAllowed"] is False
    assert float(payload["elapsedMs"]) < 1_000


@pytest.mark.skipif(_bun_executable() is None, reason="Bun is required to execute Pi cleanup helpers")
def test_pi_exited_windows_parent_without_job_proof_latches(tmp_path: Path) -> None:
    from tests.pi_extension_template import CLI_RUNTIME_HELPERS_SOURCE

    bun = _bun_executable()
    assert bun is not None
    script_path = tmp_path / "pi-exited-parent.ts"
    source = CLI_RUNTIME_HELPERS_SOURCE.replace("process.platform", "guardPlatform")
    _ = script_path.write_text(
        """
const guardPlatform = "win32";
const GUARD_TASKKILL_PATH: string | null = "taskkill.exe";
const GUARD_TEXT_LIMIT_CHARS = 1_000;
const GUARD_DAEMON_RECOVERY_COMMAND = "guard";
const GUARD_DAEMON_RECOVERY_ARGS: string[] = [];
let spawnCalls = 0;
const child = {
  pid: 123,
  exitCode: 0,
  signalCode: null,
  stdout: undefined,
  stderr: undefined,
  stdin: { once: () => {}, end: () => {} },
  once: () => {},
  kill: () => true,
};
const spawn = () => {
  spawnCalls += 1;
  return child;
};
"""
        + source
        + """
const first = await runGuardCliCommand("guard", [], "", 1);
const recoveryAllowed = await recoverGuardDaemon(1, "transport-failure");
console.log(JSON.stringify({
  code: first.error?.code,
  recoveryAllowed,
  spawnCalls,
}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [bun, str(script_path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    payload = _decode_json_object(completed.stdout)

    assert payload == {
        "code": "ECONTAINMENT",
        "recoveryAllowed": False,
        "spawnCalls": 3,
    }


@pytest.mark.skipif(
    _bun_executable() is None or os.name != "posix",
    reason="Bun and POSIX process groups are required for fallback termination testing",
)
def test_pi_cleanup_kills_descendants_after_direct_parent_exits(tmp_path: Path) -> None:
    from tests.pi_extension_template import CLI_RUNTIME_HELPERS_SOURCE

    bun = _bun_executable()
    assert bun is not None
    marker = tmp_path / "pi-exited-parent-descendant-ran"
    descendant = f"import time;time.sleep(0.6);open({str(marker)!r},'w',encoding='utf-8').write('ran')"
    parent = f"import subprocess,sys;subprocess.Popen([sys.executable,'-c',{descendant!r}])"
    script_path = tmp_path / "pi-exited-parent-posix.ts"
    _ = script_path.write_text(
        """
import { spawn } from "node:child_process";
const GUARD_TASKKILL_PATH: string | null = null;
const GUARD_TEXT_LIMIT_CHARS = 1_000;
const GUARD_DAEMON_RECOVERY_COMMAND = "guard";
const GUARD_DAEMON_RECOVERY_ARGS: string[] = [];
"""
        + CLI_RUNTIME_HELPERS_SOURCE
        + f"""
const result = await runGuardCliCommand(
  {json.dumps(str(Path(sys.executable).absolute()))},
  ["-c", {json.dumps(parent)}],
  "",
  100,
);
await new Promise((resolve) => setTimeout(resolve, 800));
console.log(JSON.stringify({{ code: result.error?.code }}));
""",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [bun, str(script_path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert _decode_json_object(completed.stdout) == {"code": "ETIMEDOUT"}
    assert not marker.exists()

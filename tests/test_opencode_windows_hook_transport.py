"""OpenCode's native Windows hook transport and its no-replay contract."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.opencode_test_support import pretool_plugin_test_module

_WINDOWS_TEMPLATE = (
    Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/src/adapters/opencode_plugin_render_windows.ts.txt"
)


def _run_bun(tmp_path: Path, source: str) -> subprocess.CompletedProcess[str]:
    path = os.pathsep.join(
        entry for entry in os.environ.get("PATH", "").split(os.pathsep) if "package-shims" not in entry
    )
    bun = shutil.which("bun", path=path) or shutil.which("bun")
    if bun is None:
        pytest.skip("bun not installed")
    runner = tmp_path / "runner.ts"
    runner.write_text(source, encoding="utf-8")
    return subprocess.run([bun, str(runner)], capture_output=True, text=True, timeout=15, check=False)


def test_windows_supervisor_transport_never_replays_a_started_review(tmp_path: Path) -> None:
    setup = """
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

let fallbackContainmentFailed = false;
let fallbackInFlight = false;
let fallbacks = 0;
let spawns = 0;
let behavior = "decision";
const answer = {
  returncode: 1, stdout: '{"decision":"deny"}', stderr: "hook detail",
  timed_out: false, containment_failed: false, capture_incomplete: false,
  quarantine_settled: true, output_limit_exceeded: false,
};
const options = {
  args: ["-c", "legacy"], cwd: "guard home", env: {USERPROFILE: "example"}, stdin: '{"hook":"payload"}',
  deadlineMs: Date.now() + 5000, nativeArgs: (python: string) => ["bounded-hook-bridge", python],
};
function resolveGuardNativeRuntime() { return "runtime.exe"; }
function resolveGuardPythonTarget() { return "python.exe"; }
function guardProcessErrorCode(error) { return error.code ?? null; }
async function spawnGuardProcessDirect(fallbackOptions) {
  assert.equal(fallbackOptions.nativeArgs, undefined);
  fallbacks++;
  return {exitCode: 0, stdout: "legacy", stderr: ""};
}
function nodeSpawn(command, argv, spawnOptions) {
  spawns++;
  assert.equal(command, "runtime.exe");
  assert.deepEqual(argv, ["hook-launch", "--stdin"]);
  assert.equal(spawnOptions.cwd, options.cwd);
  assert.deepEqual(spawnOptions.env, options.env);
  const child = Object.assign(new EventEmitter(), {
    pid: behavior === "missing" ? undefined : 123,
    exitCode: null, signalCode: null,
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
    kill() { assert.fail("a completed supervisor must not be killed"); },
  });
  const close = (result) => {
    if (result) child.stdout.write(JSON.stringify(result));
    child.exitCode = 0;
    child.emit("close", 0);
  };
  child.stdin.once("data", (line) => {
    const request = JSON.parse(String(line));
    assert.equal(request.op, "launch");
    assert.deepEqual(request.command, ["runtime.exe", "bounded-hook-bridge", "python.exe"]);
    assert.equal(request.input_text, options.stdin);
    assert.equal(request.cwd, options.cwd);
    assert.deepEqual(request.environment, options.env);
    assert.ok(request.timeout_millis > 0 && request.timeout_millis <= 5000);
    assert.equal(request.allow_breakaway, false);
    assert.equal(request.kill_on_close, true);
    queueMicrotask(() => {
      if (behavior === "missing") {
        child.emit("error", Object.assign(new Error("start failed"), {code: "ENOENT"}));
        return;
      }
      child.emit("spawn");
      assert.equal(child.stdin.writableEnded, false);
      if (behavior === "wait_for_eof") child.stdin.once("finish", () => setTimeout(() => close(answer), 650));
      else if (behavior === "lost_answer") close(null);
      else close(answer);
    });
  });
  return child;
}
"""
    exercise = """
assert.deepEqual(await spawnGuardProcess(options), {
  exitCode: 1, stdout: '{"decision":"deny"}', stderr: "hook detail",
});
await assert.rejects(
  spawnGuardProcess({...options, stdin: "é".repeat(8 * 1024 * 1024)}),
  /request exceeds the supervisor limit/,
);
assert.equal(spawns, 1);
assert.equal(fallbacks, 0);
behavior = "missing";
assert.equal((await spawnGuardProcess(options)).stdout, "legacy");
assert.equal(fallbacks, 1);
behavior = "wait_for_eof";
const windingDown = spawnGuardProcess({...options, deadlineMs: Date.now() + 40});
await assert.rejects(spawnGuardProcess(options), /review is already in progress/);
await assert.rejects(windingDown, /review timed out/);
behavior = "decision";
assert.equal((await spawnGuardProcess(options)).exitCode, 1);
behavior = "lost_answer";
await assert.rejects(spawnGuardProcess(options), /containment could not be confirmed/);
await assert.rejects(spawnGuardProcess(options), /containment previously failed/);
assert.equal(spawns, 5);
assert.equal(fallbacks, 1);
"""
    result = _run_bun(tmp_path, setup + _WINDOWS_TEMPLATE.read_text(encoding="utf-8") + exercise)
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(os.name != "nt", reason="requires the Windows Job Object launcher")
def test_windows_rendered_plugin_preserves_the_actual_bridge_denial(tmp_path: Path, native_hook_force: Path) -> None:
    context = HarnessContext(home_dir=tmp_path / "home", workspace_dir=None, guard_home=tmp_path / "guard home")
    context.home_dir.mkdir()
    context.guard_home.mkdir()
    source = pretool_plugin_test_module(context)
    assert 'nodeSpawn(runtime, ["hook-launch", "--stdin"]' in source
    (tmp_path / "plugin.ts").write_text(source, encoding="utf-8")
    base = {
        "package_root": str(Path(__file__).resolve().parents[1] / "src"),
        "guard_home": str(context.guard_home),
        "cli_args": ["guard", "hook", "--harness", "opencode", "--json"],
        "harness": "opencode",
        "timeout_seconds": 5,
        "frozen_launcher": False,
    }
    result = _run_bun(
        tmp_path,
        "import assert from 'node:assert/strict';\n"
        "import { resolveGuardNativeRuntime, spawnGuardProcess } from './plugin';\n"
        f"assert.equal(resolveGuardNativeRuntime()?.toLowerCase(), {json.dumps(str(native_hook_force).lower())});\n"
        "const result = await spawnGuardProcess({\n"
        "  args: [],\n"
        f"  nativeArgs: (python: string) => ['bounded-hook-bridge', JSON.stringify({{...{json.dumps(base)}, "
        "python_executable: python})],\n"
        f"  cwd: {json.dumps(str(context.guard_home))},\n"
        "  deadlineMs: Date.now() + 10000,\n"
        "  env: { SYSTEMROOT: process.env.SYSTEMROOT ?? '', USERPROFILE: process.env.USERPROFILE ?? '' },\n"
        '  stdin: "invalid hook input",\n'
        "});\n"
        "console.log(JSON.stringify(result));\n",
    )
    assert result.returncode == 0, result.stderr
    answer = json.loads(result.stdout)
    assert answer["exitCode"] == 2
    assert json.loads(answer["stdout"])["hookSpecificOutput"]["permissionDecision"] == "deny"

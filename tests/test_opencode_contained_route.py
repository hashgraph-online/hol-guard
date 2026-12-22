"""The OpenCode plugin runs a call Guard routes to its sandbox there.

OpenCode has no hook answer that replaces a call's input, so Guard's plugin
replaces the command itself when Guard answers with a routed ``updatedInput``.
The plugin marks every call it sends, and Guard routes only a marked call, so
an older plugin that would keep the original command is never routed. A routed
answer without a command it can run stops the call instead of running the
original one.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.opencode_test_support import pretool_plugin_source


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


RUNNER = """\
import { applyGuardRoute } from './guard-route-plugin';
const routed = (output: unknown) => JSON.stringify({
  policy_action: 'allow',
  reason_code: 'native_contained_execution_routed',
  hookSpecificOutput: output,
});
const sink = "'/opt/guard sink' guard execute-contained-test --harness opencode";
const cases: Array<[string, string, string | null]> = [
  ['routed', routed({ hookEventName: 'PreToolUse', permissionDecision: 'allow',
    updatedInput: { command: sink, workdir: '/w' } }), sink],
  ['routed after a log line', 'note\\n' + routed({ updatedInput: { command: sink } }), sink],
  ['plain allow', JSON.stringify({ policy_action: 'allow', reason_code: 'native_policy_warning',
    hookSpecificOutput: { updatedInput: { command: sink } } }), 'npm test'],
  ['no answer', '', 'npm test'],
  ['routed without a command', routed({ updatedInput: { workdir: '/w' } }), null],
  ['routed with a blank command', routed({ updatedInput: { command: '  ' } }), null],
  ['routed without an output', routed(undefined), null],
];
for (const [name, stdout, expected] of cases) {
  const args: Record<string, unknown> = { command: 'npm test', description: 'Run the tests' };
  let threw = false;
  try {
    applyGuardRoute(args, stdout, 'bash');
  } catch {
    threw = true;
  }
  if (expected === null) {
    if (!threw || args.command !== 'npm test') {
      throw new Error(`${name}: ran ${String(args.command)} threw=${threw}`);
    }
    continue;
  }
  if (threw || args.command !== expected || args.description !== 'Run the tests') {
    throw new Error(`${name}: ${JSON.stringify(args)} threw=${threw}`);
  }
}
console.log('ok');
"""


def _context(tmp_path: Path) -> HarnessContext:
    return HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=None,
        guard_home=tmp_path / "guard-home",
    )


def test_the_plugin_marks_every_call_it_sends(tmp_path: Path) -> None:
    source = pretool_plugin_source(_context(tmp_path))
    assert source.count("guard_applies_updated_input: true,") == 1
    assert "applyGuardRoute(output.args, result.stdout, input.tool);" in source


def test_a_routed_answer_replaces_the_command_and_a_broken_one_stops_the_call(tmp_path: Path) -> None:
    bun = _bun_executable()
    if bun is None:
        pytest.skip("bun not installed")
    source = pretool_plugin_source(_context(tmp_path)) + "\nexport { applyGuardRoute };\n"
    (tmp_path / "guard-route-plugin.ts").write_text(source, encoding="utf-8")
    runner = tmp_path / "guard-route-runner.ts"
    runner.write_text(RUNNER, encoding="utf-8")
    completed = subprocess.run(
        [bun, str(runner)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"

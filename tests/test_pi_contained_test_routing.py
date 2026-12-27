"""Exercise the actual generated routing helper, including quoting and cleanup."""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.pi_extension_support import managed_extension_source, previous_managed_extension_source
from tests.pi_extension_template import CONTAINED_TEST_HELPERS_SOURCE


def test_routing_is_active_for_pi_and_omp_and_does_not_change_frozen_previous(tmp_path: Path) -> None:
    arguments = {
        "guard_home": tmp_path / "guard",
        "home_dir": tmp_path / "home",
        "settings_path": tmp_path / "settings.json",
        "harness": "omp",
        "display_name": "Oh My Pi",
    }
    active = managed_extension_source(**arguments)
    assert "prepareContainedTestInput(response, snapshot, ctx)" in active
    assert "cleanupContainedTestRequest(event.toolCallId, event.details)" in active
    assert "      return { input };\n" in active
    assert '"--harness", "pi"' not in active
    assert "prepareContainedTestInput" not in previous_managed_extension_source(**arguments)
    arguments.update(harness="pi", display_name="Pi")
    pi_source = managed_extension_source(**arguments)
    assert "prepareContainedTestInput" not in previous_managed_extension_source(**arguments)
    assert "prepareContainedTestInput(response, snapshot, ctx)" in pi_source
    assert "cleanupContainedTestRequest(event.toolCallId, event.details)" in pi_source
    # Pi ignores a returned input; only an in-place mutation reaches the tool.
    assert "return { input };" not in pi_source
    assert pi_source.count("Object.assign(event.input, input);") == 1
    # The sink re-checks authority under Pi's own harness policy, not OMP's default.
    assert pi_source.count('"execute-contained-test", "--harness", "pi", "--guard-home"') == 1
    assert pi_source.count('"contained-workspace-sink", "--harness", boundBashHarness,') == 1
    assert pi_source.count('const boundBashHarness = "pi";') == 1
    # Pi has no session_stop event, so shutdown releases unconsumed request files.
    assert "for (const key of containedTestRequests.keys()) cleanupContainedTestRequest(key);\n  });" in pi_source


@pytest.mark.skipif(sys.platform != "darwin", reason="active profile is macOS-only until Linux enforcement exists")
def test_generated_helper_keeps_original_snapshot_and_quotes_every_argv(tmp_path: Path) -> None:
    bun = shutil.which("bun")
    if bun is None:
        pytest.skip("requires the OMP Bun runtime")
    script = tmp_path / "contained-routing.ts"
    script.write_text(
        """
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const handlers = {};
const pi = { on(name, callback) { handlers[name] = callback; } };
const GUARD_CLI_WRAPPER_COMMAND = "/tmp/guard path'quoted";
const GUARD_CLI_WRAPPER_ACCEPTS_JSON_ARGS = false;
const GUARD_HOME = "/tmp/guard-home 'quoted";
const GUARD_HOME_DIR_IS_DEFAULT = true;
const GUARD_HOME_DIR = "/tmp/home";
const GUARD_CONTAINED_SINK_COMMAND = [];
const GUARD_CONTAINED_REQUEST_ROOT = "";
const toolCallIdKey = (value) => typeof value === 'string' ? value : null;
"""
        + CONTAINED_TEST_HELPERS_SOURCE
        + """
const snapshot = {
  cwd: "/project with 'quote",
  payload: { hook_event_name: 'PreToolUse', tool_name: 'bash', tool_call_id: 'test-call',
    tool_input: { command: 'python3 -m pytest -q', timeout: 45 } },
};
const required = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_pytest_readonly_containment_required', required_execution_profile: 'pytest-readonly-v2' };
const rejected = [
  prepareContainedTestInput({ ...required, decision: 'allow' }, snapshot),
  prepareContainedTestInput({ ...required, policy_action: 'block' }, snapshot),
  prepareContainedTestInput({ ...required, required_execution_profile: 'pytest-restricted-v1' }, snapshot),
];
const input = prepareContainedTestInput(required, snapshot);
if (!input) throw new Error('protected rewrite not produced');
const duplicate = prepareContainedTestInput(required, snapshot);
const directory = containedTestRequests.get('test-call');
const file = join(directory, 'request.json');
const raw = readFileSync(file, 'utf8');
const output = { rejected, duplicate, input, raw, snapshot,
  directoryMode: statSync(directory).mode & 0o777, fileMode: statSync(file).mode & 0o777 };
const assistant = { role: 'assistant', content: [{type:'toolCall', id:'test-call', name:'bash', arguments:input}] };
const details = (await handlers.tool_result({toolCallId:'test-call', details:{ordinary:true}})).details;
output.projected = handlers.context({messages:[assistant]}).messages[0].content[0].arguments.command;
output.storedTransportUnchanged = assistant.content[0].arguments.command === input.command;
containedTestPresentations.clear();
const resumedContext = handlers.context({messages:[assistant, {role:'toolResult', toolCallId:'test-call', details}]});
output.resumed = resumedContext.messages[0].content[0].arguments.command;
const mismatchedResult = {role:'toolResult', toolCallId:'different-call', details};
output.mismatched = handlers.context({messages:[assistant, mismatchedResult]}) === undefined;
handlers.session_stop();
output.cleaned = containedTestRequests.size === 0;
try { statSync(directory); output.cleaned = false; } catch {}
// A backgrounded call settles before its job reads the request: keep the file
// for the sink, and release it only at shutdown.
const exists = (path) => { try { statSync(path); return true; } catch { return false; } };
const background = { ...snapshot, payload: { ...snapshot.payload, tool_call_id: 'background-call' } };
if (!prepareContainedTestInput(required, background)) throw new Error('background rewrite not produced');
const backgroundDirectory = containedTestRequests.get('background-call');
cleanupContainedTestRequest('background-call', { async: { state: 'running', jobId: 'job-1', type: 'bash' } });
output.backgroundKept = exists(join(backgroundDirectory, 'request.json'))
  && !containedTestRequests.has('background-call');
handlers.session_stop();
output.backgroundSurvivesStop = exists(backgroundDirectory);
handlers.session_shutdown();
output.backgroundReleased = !exists(backgroundDirectory);
const finished = { ...snapshot, payload: { ...snapshot.payload, tool_call_id: 'finished-call' } };
if (!prepareContainedTestInput(required, finished)) throw new Error('finished rewrite not produced');
const finishedDirectory = containedTestRequests.get('finished-call');
cleanupContainedTestRequest('finished-call', { async: { state: 'completed', jobId: 'job-2', type: 'bash' } });
output.finishedRemoved = !exists(finishedDirectory);
console.log(JSON.stringify(output));
""",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(script)], text=True, capture_output=True, timeout=30, check=False)
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["rejected"] == [None, None, None]
    assert result["duplicate"] is None
    assert result["cleaned"] is True
    assert result["backgroundKept"] is True
    assert result["backgroundSurvivesStop"] is True
    assert result["backgroundReleased"] is True
    assert result["finishedRemoved"] is True
    assert result["projected"] == "python3 -m pytest -q"
    assert result["resumed"] == "python3 -m pytest -q"
    assert result["storedTransportUnchanged"] is True
    assert result["mismatched"] is True
    assert result["directoryMode"] == 0o700
    assert result["fileMode"] == 0o600
    assert result["input"]["timeout"] == 45
    argv = shlex.split(result["input"]["command"])
    assert argv[0] == "/tmp/guard path'quoted"
    assert argv[1] == "execute-contained-test"
    assert argv[argv.index("--guard-home") + 1] == "/tmp/guard-home 'quoted"
    assert argv[argv.index("--workspace") + 1] == "/project with 'quote"
    assert argv[argv.index("--request-sha256") + 1] == hashlib.sha256(result["raw"].encode()).hexdigest()
    assert json.loads(result["raw"])["payload"] == result["snapshot"]["payload"]
    assert result["snapshot"]["payload"]["tool_input"]["command"] == "python3 -m pytest -q"


def test_windows_routes_contained_runs_through_the_fixed_sink_and_profile_temp(tmp_path: Path) -> None:
    bun = shutil.which("bun")
    if bun is None:
        pytest.skip("requires the OMP Bun runtime")
    request_root = tmp_path / "profile temp"
    request_root.mkdir()
    script = tmp_path / "contained-routing-windows.ts"
    script.write_text(
        """
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
Object.defineProperty(process, 'platform', { value: 'win32' });
const handlers = {};
const pi = { on(name, callback) { handlers[name] = callback; } };
const GUARD_CLI_WRAPPER_COMMAND = "C:\\\\Python312\\\\python.exe";
const GUARD_CLI_WRAPPER_ACCEPTS_JSON_ARGS = true;
const GUARD_HOME = "C:\\\\Users\\\\tester\\\\.hol-guard";
const GUARD_HOME_DIR_IS_DEFAULT = true;
const GUARD_HOME_DIR = "C:\\\\Users\\\\tester";
const GUARD_CONTAINED_SINK_COMMAND = [
  "C:\\\\Program Files\\\\Python312\\\\python.exe", "-I", "-c", "import sys; print('x')", "guard",
];
const GUARD_CONTAINED_REQUEST_ROOT = process.argv[2];
const toolCallIdKey = (value) => typeof value === 'string' ? value : null;
"""
        + CONTAINED_TEST_HELPERS_SOURCE
        + """
const snapshot = (id, command) => ({
  cwd: "C:\\\\Users\\\\tester\\\\project",
  payload: { hook_event_name: 'PreToolUse', tool_name: 'bash', tool_call_id: id, tool_input: { command } },
});
const python = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_python_eval_readonly_containment_required',
  required_execution_profile: 'python-eval-readonly-v1' };
const pytest = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_pytest_readonly_containment_required', required_execution_profile: 'pytest-readonly-v2' };
const vitest = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_vitest_readonly_containment_required', required_execution_profile: 'vitest-readonly-v1' };
const nodeTest = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_node_test_readonly_containment_required', required_execution_profile: 'node-test-readonly-v1' };
const packageTest = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_package_test_readonly_containment_required',
  required_execution_profile: 'package-test-readonly-v1' };
const workspace = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_workspace_containment_required', required_execution_profile: 'workspace-contained-v1' };
const input = prepareContainedTestInput(python, snapshot('python-call', 'python3 test_calc.py'));
const directory = containedTestRequests.get('python-call');
const raw = directory ? readFileSync(join(directory, 'request.json'), 'utf8') : null;
const pytestInput = prepareContainedTestInput(pytest, snapshot('pytest-call', 'nice -n 10 pytest -q'));
const pytestDirectory = containedTestRequests.get('pytest-call');
// Jest, Vitest and Cucumber runs go to the Windows sink's Node test profile.
const jestInput = prepareContainedTestInput(vitest, snapshot('jest-call', 'npx jest --ci'));
const jestDirectory = containedTestRequests.get('jest-call');
// So does Node's own runner.
const nodeTestInput = prepareContainedTestInput(nodeTest, snapshot('node-test-call', 'node --test'));
const nodeTestDirectory = containedTestRequests.get('node-test-call');
// The workspace sandbox's command lists run in the sink's AppContainer too.
const workspaceInput = prepareContainedTestInput(
  workspace, snapshot('workspace-call', 'node --max-old-space-size=4096 node_modules/jest/bin/jest.js --ci'));
const workspaceDirectory = containedTestRequests.get('workspace-call');
// So does a package script's test run.
const packageInput = prepareContainedTestInput(packageTest, snapshot('package-call', 'npm test'));
const packageDirectory = containedTestRequests.get('package-call');
// A request root removed after install denies the route instead of throwing.
rmSync(process.argv[2], { recursive: true, force: true });
const gone = prepareContainedTestInput(python, snapshot('gone-call', 'python3 test_calc.py'));
console.log(JSON.stringify({
  input, directory, raw, pytestInput, pytestDirectory, jestInput, jestDirectory,
  nodeTestInput, nodeTestDirectory, workspaceInput, workspaceDirectory, packageInput, packageDirectory, gone,
}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [bun, str(script), str(request_root)], text=True, capture_output=True, timeout=30, check=False
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["gone"] is None
    assert Path(result["directory"]).parent == request_root
    argv = shlex.split(result["input"]["command"])
    assert argv[:5] == ["C:\\Program Files\\Python312\\python.exe", "-I", "-c", "import sys; print('x')", "guard"]
    assert argv[5] == "execute-contained-test"
    assert argv[argv.index("--request-file") + 1] == str(Path(result["directory"]) / "request.json")
    assert argv[argv.index("--request-sha256") + 1] == hashlib.sha256(result["raw"].encode()).hexdigest()
    pytest_argv = shlex.split(result["pytestInput"]["command"])
    assert pytest_argv[:6] == argv[:6]
    assert Path(result["pytestDirectory"]).parent == request_root
    assert pytest_argv[pytest_argv.index("--request-file") + 1] == str(Path(result["pytestDirectory"]) / "request.json")
    jest_argv = shlex.split(result["jestInput"]["command"])
    assert jest_argv[:6] == argv[:6]
    assert Path(result["jestDirectory"]).parent == request_root
    node_test_argv = shlex.split(result["nodeTestInput"]["command"])
    assert node_test_argv[:6] == argv[:6]
    assert Path(result["nodeTestDirectory"]).parent == request_root
    workspace_argv = shlex.split(result["workspaceInput"]["command"])
    assert workspace_argv[:6] == argv[:6]
    assert Path(result["workspaceDirectory"]).parent == request_root
    package_argv = shlex.split(result["packageInput"]["command"])
    assert package_argv[:6] == argv[:6]
    assert Path(result["packageDirectory"]).parent == request_root
    assert package_argv[package_argv.index("--request-file") + 1] == str(
        Path(result["packageDirectory"]) / "request.json"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="the runtime's own sink runs only on macOS and Linux")
def test_a_marked_workspace_sandbox_starts_the_runtime_sink(tmp_path: Path) -> None:
    bun = shutil.which("bun")
    if bun is None:
        pytest.skip("requires the OMP Bun runtime")
    script = tmp_path / "contained-routing-native.ts"
    script.write_text(
        """
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const handlers = {};
const pi = { on(name, callback) { handlers[name] = callback; } };
const GUARD_CLI_WRAPPER_COMMAND = "/tmp/guard";
// A wrapper the Python sink cannot use keeps the runtime's sink available.
const GUARD_CLI_WRAPPER_ACCEPTS_JSON_ARGS = true;
const GUARD_HOME = "/tmp/guard-home";
const GUARD_HOME_DIR_IS_DEFAULT = true;
const GUARD_HOME_DIR = "/tmp/home dir";
const GUARD_NATIVE_HOOK_RUNTIME = "/opt/hol guard/runtime";
const GUARD_CONTAINED_SINK_COMMAND = [];
const GUARD_CONTAINED_REQUEST_ROOT = "";
const toolCallIdKey = (value) => typeof value === 'string' ? value : null;
"""
        + CONTAINED_TEST_HELPERS_SOURCE
        + """
const snapshot = (id) => ({
  cwd: "/project",
  payload: { hook_event_name: 'PreToolUse', tool_name: 'bash', tool_call_id: id,
    tool_input: { command: 'pytest -q' } },
});
const required = { decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_workspace_containment_required', required_execution_profile: 'workspace-contained-v1' };
const marked = prepareContainedTestInput({ ...required, native_contained_sink: true }, snapshot('marked'));
const raw = readFileSync(join(containedTestRequests.get('marked'), 'request.json'), 'utf8');
// An unmarked answer keeps Guard's sink, which this wrapper cannot start.
const unmarked = prepareContainedTestInput(required, snapshot('unmarked'));
const other = prepareContainedTestInput({ ...required, native_contained_sink: 'yes' }, snapshot('other'));
// A marked read-only run takes the runtime's sink on Linux too.
const readonly = prepareContainedTestInput({ decision: 'deny', policy_action: 'sandbox-required',
  reason_code: 'native_pytest_readonly_containment_required', required_execution_profile: 'pytest-readonly-v2',
  native_contained_sink: true }, snapshot('readonly'));
handlers.session_stop();
console.log(JSON.stringify({ marked, raw, unmarked, other, readonly }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run([bun, str(script)], text=True, capture_output=True, timeout=30, check=False)
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["unmarked"] is None
    assert result["other"] is None
    assert shlex.split(result["readonly"]["command"])[:2] == ["/opt/hol guard/runtime", "contained-workspace-sink"]
    argv = shlex.split(result["marked"]["command"])
    assert argv[:4] == ["/opt/hol guard/runtime", "contained-workspace-sink", "--harness", "omp"]
    # The runtime's sink takes exactly its six named values, home included.
    assert dict(zip(argv[2::2], argv[3::2], strict=True)) == {
        "--harness": "omp",
        "--guard-home": "/tmp/guard-home",
        "--workspace": "/project",
        "--request-file": argv[argv.index("--request-file") + 1],
        "--request-sha256": hashlib.sha256(result["raw"].encode()).hexdigest(),
        "--home": "/tmp/home dir",
    }

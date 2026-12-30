"""Exercise the installed planner and receipt verifier across the transport boundary."""

import os
import time
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_execution, native_runtime
from codex_plugin_scanner.guard.native_restricted_pytest import bound_contained_steps
from codex_plugin_scanner.guard.runtime.contained_authority import AUTHORITY
from codex_plugin_scanner.guard.runtime.contained_command_prefix import read_program_kind, read_program_preflight
from codex_plugin_scanner.guard.runtime.contained_test_request import PlanBudget, authorization_plan, wrapper_scope
from codex_plugin_scanner.guard.runtime.contained_wrapper import OutputFilter, peel_contained_wrapper
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError

# Capability selection and dispatch must see the same real runtime. The default
# route fixture pins only the transport after the capability lookup.
pytestmark = [pytest.mark.native_route_unpinned, pytest.mark.usefixtures("native_hook_force")]


@pytest.mark.skipif(os.getenv("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the packaged claim helper")
def test_contained_request_has_one_consumer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import json
    import subprocess
    import sys
    import tempfile
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from codex_plugin_scanner.guard.runtime.contained_test_request import read_contained_test_request
    from codex_plugin_scanner.guard.windows_paths import trusted_windows_local_temp

    workspace = tmp_path.resolve()
    root = trusted_windows_local_temp() if os.name == "nt" else workspace
    payload = {"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_input": {"command": "pytest -q"}}
    raw = json.dumps(
        {"schema": "guard-contained-test-request.v1", "workspace": str(workspace), "payload": payload}
    ).encode()
    digest = hashlib.sha256(raw).hexdigest()

    def write(directory: str) -> Path:
        request = Path(directory) / "request.json"
        request.write_bytes(raw)
        request.chmod(0o600)
        return request

    def claim(path: Path, expected: str = digest) -> bool:
        try:
            result = read_contained_test_request(path, expected, workspace=workspace, consume=True)
        except RestrictedPytestError as error:
            assert error.reason_code == "contained_run_authorization_failed"
            return False
        assert result == payload
        return True

    with tempfile.TemporaryDirectory(prefix="hol-guard-contained-test-", dir=root) as directory:
        request = write(directory)
        monkeypatch.chdir(workspace.parent)
        assert not claim(request)
        assert request.read_bytes() == raw
        if os.getenv("HOL_GUARD_MCP_RUNTIME_KIND") == "current" and sys.platform in {"linux", "darwin"}:
            guard = workspace / ".hol-guard"
            guard.mkdir(mode=0o700)
            other = workspace / "other"
            other.mkdir()
            options = [
                "--harness",
                "omp",
                "--guard-home",
                str(guard),
                "--workspace",
                str(workspace),
                "--request-file",
                str(request),
                "--request-sha256",
                digest,
                "--home",
                str(workspace),
            ]
            for entry in (
                [sys.executable, "-I", "-m", "codex_plugin_scanner.cli", "guard", "execute-contained-test"],
                [os.environ["HOL_GUARD_NATIVE_BINARY"], "contained-workspace-sink"],
            ):
                for field in (None, "workspace", "cwd"):
                    document = json.loads(raw)
                    if field == "workspace":
                        document["workspace"] = "."
                    elif field == "cwd":
                        document["payload"]["cwd"] = "."
                    body = json.dumps(document).encode()
                    request.write_bytes(body)
                    args = options.copy()
                    args[args.index("--request-sha256") + 1] = hashlib.sha256(body).hexdigest()
                    result = subprocess.run(
                        [*entry, *args],
                        cwd=other if field is None else workspace,
                        env={**os.environ, "HOME": str(workspace), "HOL_GUARD_HOME": str(guard)},
                        capture_output=True,
                        timeout=45,
                    )
                    assert result.returncode == 126, result.stderr
                    assert request.read_bytes() == body
            request.write_bytes(raw)
        monkeypatch.chdir(workspace)
        assert not claim(request, "0" * 64)
        alias = request.with_name("alias")
        alias.hardlink_to(request)
        assert not claim(request)
        alias.unlink()
        assert read_contained_test_request(request, digest, workspace=workspace) == payload
        assert request.read_bytes() == raw

        start = Barrier(2)

        def race() -> bool:
            start.wait(timeout=10)
            return claim(request)

        with ThreadPoolExecutor(max_workers=2) as pool:
            contenders = [pool.submit(race) for _ in range(2)]
            assert sum(task.result() for task in contenders) == 1
        assert not request.exists()
        assert not claim(request)

    with tempfile.TemporaryDirectory(prefix="hol-guard-contained-test-", dir=root) as directory:
        assert claim(write(directory))


@pytest.mark.skipif(
    os.getenv("HOL_GUARD_TEST_USE_INSTALLED") != "1" or os.getenv("HOL_GUARD_MCP_RUNTIME_KIND") != "current",
    reason="requires the installed runtime with its matching command catalog",
)
def test_wrapped_package_retry_uses_one_fresh_parent_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shlex
    import shutil
    import sys

    if sys.platform != "darwin" or shutil.which("node") is None:
        pytest.skip("requires the macOS sandbox and Node")

    from codex_plugin_scanner.guard.cli.commands_hook_native_authority import try_native_hook_authority
    from codex_plugin_scanner.guard.native_resident_client import close_native_residents
    from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
    from codex_plugin_scanner.guard.runtime.contained_test_hook import run_authorized_contained_test
    from codex_plugin_scanner.guard.runtime.restricted_workspace_grant_lookup import grant_store
    from codex_plugin_scanner.guard.store import GuardStore

    home = tmp_path.resolve()
    guard = home / ".hol-guard"
    guard.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard))
    root = home / "workspace"
    child = root / "web"
    child.mkdir(parents=True)
    (root / "package.json").write_text('{"name":"workspace","private":true}', encoding="utf-8")
    (child / "example.test.js").write_text("require('node:assert')(process.cwd().endsWith('/web'))", encoding="utf-8")
    manifest = child / "package.json"
    valid = b'{"name":"web","private":true,"scripts":{"test":"node --test example.test.js"}}'
    command = f"cd {shlex.quote(str(child))} && npm test"
    payload: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {"command": command},
        "cwd": str(root),
    }
    store = GuardStore(guard, allow_system_keyring=False)
    client = ResidentEvidenceClient(store=store)

    def launch(restore: bool, calls: list[tuple[Path, str]]) -> int:
        manifest.write_bytes(valid)

        def authorize(request: dict[str, object]) -> object:
            cwd = Path(str(request["cwd"]))
            if len(calls) == 1:
                manifest.write_bytes(b'{"name":"web","private":true}')
            elif len(calls) == 2 and restore:
                manifest.write_bytes(valid)
            answer = try_native_hook_authority(
                payload={**request, AUTHORITY["receipt_only"]: True},
                harness="omp",
                home_dir=home,
                guard_home=guard,
                workspace=cwd,
                store=store,
                deadline=time.monotonic() + 12,
                event_name="PreToolUse",
                direct_answer_seconds=3,
            )
            calls.append((cwd, answer["policy_action"]))
            return answer

        with grant_store(store, harness="omp"):
            return run_authorized_contained_test(
                payload, workspace=root, home_dir=home, authorize=authorize, timeout_seconds=45
            )

    try:
        assert client.start()
        calls: list[tuple[Path, str]] = []
        with pytest.raises(RestrictedPytestError) as error:
            launch(False, calls)
        assert error.value.reason_code == "contained_run_authorization_failed"
        assert calls == [(root, "sandbox-required"), (child, "review"), (root, "review")]
        calls.clear()
        assert launch(True, calls) == 0
        assert calls[:3] == [(root, "sandbox-required"), (child, "review"), (root, "sandbox-required")]
    finally:
        client.stop(timeout_seconds=8)
        close_native_residents(guard)


def test_receipt_steps_require_a_fresh_parent_answer() -> None:
    from codex_plugin_scanner.guard.runtime.contained_test_request import check_receipt

    receipt = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_node_tool_readonly_containment_required",
        "required_execution_profile": "node-tool-readonly-v1",
    }
    pending = {"decision": "deny", "policy_action": "review"}

    def step(answer: object, mode: str, *, issued: bool = False) -> str:
        return check_receipt("node_tool", "node-tool-readonly-v1", ["tsc"], answer, mode=mode, issued=issued)

    for issued in (True, False):
        assert step(receipt, "anchor_required", issued=issued) == "anchor"
        assert step(receipt, "live", issued=issued) == "finish"
        assert step(pending, "live", issued=issued) == "reject"
        assert step({**receipt, "observe_mode": True}, "anchor_required", issued=issued) == "reject"
    assert step(pending, "initial") == "original"
    assert step(pending, "anchor") == "anchor"
    assert step(pending, "anchor_required") == "anchor"
    assert step(pending, "initial", issued=True) == "reject"
    assert step(pending, "anchor_required", issued=True) == "reject"
    with pytest.raises(RestrictedPytestError):
        step(receipt, "issued")


def test_program_read_preserves_the_original_receipt_and_clock() -> None:
    for prefix, settings in (("CI=1", {"CI": "1"}), ("REPORT_DIR=reports", {})):
        core, recheck, seconds, flags = read_program_preflight(f"{prefix} pytest -q")
        assert (core, recheck, seconds, flags) == (["pytest", "-q"], settings, None, {})
    core, recheck, seconds, flags = read_program_preflight("timeout 3 pytest -q")
    assert (core, recheck, seconds) == (["pytest", "-q"], None, 3)
    assert read_program_kind(core, flags) == "pytest"


def test_installed_program_prefixes() -> None:
    for text, core, settings, clock in (
        ("nice -n 10 timeout 20 pytest -q", ["pytest", "-q"], None, 20),
        ("timeout 20 stdbuf -oL pytest -q", ["pytest", "-q"], None, 20),
        ("stdbuf -oL env CI=1 pytest -q", ["pytest", "-q"], None, None),
        ("nohup pytest -q", ["nohup", "pytest", "-q"], None, None),
        ("/usr/bin/env CI=1 pytest -q", ["pytest", "-q"], {"CI": "1"}, None),
        ("env CI=1 pytest -q", ["pytest", "-q"], {"CI": "1"}, None),
        ("command pytest -q", ["pytest", "-q"], None, None),
        ("env pytest -q", ["env", "pytest", "-q"], None, None),
        ("env REPORT_DIR=reports pytest -q", ["pytest", "-q"], {}, None),
        ("env CI=1 bun run test", ["bun", "run", "test"], {"CI": "1"}, None),
    ):
        assert read_program_preflight(text)[:3] == (core, settings, clock), text


def test_package_resolution_cannot_route_back_into_an_alias() -> None:
    command, _, _, route = read_program_preflight("npm test")
    assert read_program_kind(command, route) == "package_test"
    # npm matches both routes. After manifest resolution only the tool remains.
    assert read_program_kind(command, resolved=True) == "node_tool"
    assert read_program_kind(["node", "--test", "example.mjs"], resolved=True) == "node_test"


def test_installed_step_projects_before_filtering(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    core = "pytest -q"
    filtered = core + " | head -5"
    assert peel_contained_wrapper(f"({filtered})", workspace=root) == filtered
    assert peel_contained_wrapper(filtered, workspace=root) == (core, root, OutputFilter("head", 5, False))
    with pytest.raises(RestrictedPytestError):
        peel_contained_wrapper("pytest -k " + "a" * (256 * 1024) + " | head -5", workspace=root)
    assert peel_contained_wrapper(core, workspace=root) is None


def test_wrapper_rechecks_the_live_directory_and_command(tmp_path: Path) -> None:
    workspace = tmp_path.resolve()
    other = workspace / "other"
    other.mkdir()

    def scope(core: str, directory: Path) -> tuple[Path, str]:
        return wrapper_scope(
            "pytest -q | head -5",
            core,
            directory,
            workspace=workspace,
            cwd=workspace,
            home=None,
            receipt={
                "decision": "deny",
                "policy_action": "sandbox-required",
                "required_execution_profile": "pytest-readonly-v2",
            },
        )

    assert scope("pytest -q", workspace) == (workspace, "wrapped")
    for core, directory in (("pytest -v", workspace), ("pytest -q", other)):
        with pytest.raises(RestrictedPytestError) as refused:
            scope(core, directory)
        assert refused.value.reason_code == "contained_run_authorization_failed"
    assert scope("pytest -q", workspace) == (workspace, "wrapped")


def test_wrapped_tool_cannot_drop_the_parent_check(tmp_path: Path) -> None:
    child = tmp_path / "project"
    child.mkdir()
    config = child / "tsconfig.json"
    config.write_text("{}", encoding="utf-8")
    argv = ("node", "tsc", "-p", config.name)
    context: dict[str, Any] = {
        "kind": "node_tool",
        "profile": "node-tool-readonly-v1",
        "workspace": str(tmp_path),
        "cwd": str(child),
        "plan": str(child),
        "wrapped": True,
    }
    plan = authorization_plan("runner", argv, **context)
    assert plan.role == "planned" and not plan.carry
    command, directories, mode = plan.command, plan.directories, plan.mode
    assert mode == "anchor_required"
    issued = AUTHORITY["transitions"]["issued"]
    assert issued[mode] == {"accept": "anchor"}
    assert "retry_wrapped" not in issued["initial"]
    request = {"operation": "runner", "command": argv, **context}
    reply = {"command": command, "directories": directories, "receipt": "anchor"}
    with pytest.raises(RestrictedPytestError):
        bound_contained_steps(request, reply, deadline=time.monotonic() + 9)
    anchored = authorization_plan("anchor", argv, **context)
    assert str(config) in anchored.command
    context["wrapped"] = False
    assert authorization_plan("runner", argv, **context).mode == "anchor"


def test_inline_runner_cannot_carry_its_receipt_into_a_capability(tmp_path: Path) -> None:
    context = {
        "kind": "inline_eval",
        "profile": "node-eval-readonly-v1",
        "workspace": str(tmp_path),
        "cwd": str(tmp_path / "nested"),
    }
    argv = ("node", "-e", "console.log(1)")
    budget = PlanBudget()
    runner = authorization_plan("runner", argv, budget=budget, **context)
    assert runner.directories == [None]
    assert runner.role == "planned" and runner.mode == "carry" and runner.carry
    capability = authorization_plan("capability", argv, budget=budget, **context)
    assert capability.directories == [context["workspace"], context["cwd"]]
    assert capability.role == "capability" and capability.mode == "live" and not capability.carry
    with pytest.raises(RestrictedPytestError):
        bound_contained_steps(
            {"operation": "capability", "command": argv, **context},
            {"command": runner.command, "directories": capability.directories, "receipt": runner.mode},
            deadline=time.monotonic() + 9,
        )


def test_live_runner_requires_the_original_command_and_every_directory(tmp_path: Path) -> None:
    caller = tmp_path / "caller"
    project = caller / "nested project"
    project.mkdir(parents=True)
    argv = ("node", "vitest.mjs", "run", "a file's name.ts")
    context: dict[str, Any] = {"kind": "vitest", "workspace": str(tmp_path), "cwd": str(caller), "plan": str(project)}
    plan = authorization_plan("runner", argv, **context)
    assert plan.role == "planned" and not plan.carry
    command, directories, mode = plan.command, plan.directories, plan.mode
    assert directories == [str(tmp_path), str(caller), str(project)]
    request = {"operation": "runner", "command": argv, **context}
    reply = {"command": command, "directories": directories, "receipt": mode}
    assert bound_contained_steps(request, reply, deadline=time.monotonic() + 9) == {
        "count": 3,
        "mode": "live",
        "role": "planned",
        "carry": False,
    }
    for change in (
        {"command": "node vitest.mjs run"},
        {"directories": directories[:-1]},
        {"directories": directories[1:]},
        {"directories": [directories[0], directories[2], directories[1]]},
        {"directories": [directories[0], directories[1], directories[1]]},
        {"receipt": "carry"},
    ):
        with pytest.raises(RestrictedPytestError):
            bound_contained_steps(request, {**reply, **change}, deadline=time.monotonic() + 9)
    with pytest.raises(RestrictedPytestError):
        bound_contained_steps({**request, "command": argv[:-1]}, reply, deadline=time.monotonic() + 9)
    assert bound_contained_steps(request, reply, deadline=time.monotonic() + 9) == {
        "count": 3,
        "mode": "live",
        "role": "planned",
        "carry": False,
    }


@pytest.mark.skipif(os.getenv("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires installed runtime")
@pytest.mark.parametrize("late", ["planner", "verifier", None])
def test_installed_plan_deadline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, late: str | None) -> None:
    process = native_runtime._run_native_process
    resident = native_execution.native_resident_client_request
    calls: list[str] = []
    budget = PlanBudget()
    previous = os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND") == "previous"
    verifier = "contained-verification" if previous else "resident"

    def deliver(name: str, deadline: float, reply: object) -> object:
        assert deadline == budget.deadline
        assert reply is not None
        calls.append(name)
        if late == ("planner" if name == "contained-authorization-plan" else "verifier"):
            time.sleep(max(0.0, deadline - time.monotonic()))
        return reply

    def run(path: Path, args: tuple[str, ...], **kwargs: Any) -> object:
        reply = process(path, args, **kwargs)
        if args and args[0] in {"contained-authorization-plan", "contained-verification"}:
            return deliver(args[0], kwargs["bounded_input_deadline"], reply)
        return reply

    def send(**kwargs: Any) -> object:
        reply = resident(**kwargs)
        if b"contained_plan_matches_steps" in kwargs["payload"]:
            return deliver("resident", kwargs["deadline_monotonic"], reply)
        return reply

    # Warm both real transports before delaying delivery of an otherwise valid reply.
    authorization_plan("literal", ["node", "--version"])
    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    monkeypatch.setattr(native_execution, "native_resident_client_request", send)
    context = {"kind": "vitest", "workspace": str(tmp_path), "cwd": str(tmp_path), "plan": str(tmp_path)}

    def capability() -> None:
        authorization_plan("capability", ["node", "--version"], budget=budget, **context)

    pair = ["contained-authorization-plan", verifier]
    if late is None:
        capability()
        capability()
        assert calls == pair * 2
        return
    budget.deadline = time.monotonic() + 1.0
    with pytest.raises(RestrictedPytestError):
        capability()
    assert calls == (pair[:1] if late == "planner" else pair)
    count = len(calls)
    with pytest.raises(RestrictedPytestError):
        capability()
    assert len(calls) == count

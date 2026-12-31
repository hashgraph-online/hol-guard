"""Execution sink for native-required, read-only repository test runs."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

from . import restricted_git, restricted_node_test, restricted_node_tool, restricted_vitest
from .contained_authority import settled_authority
from .contained_command_prefix import (
    _assignments_applied,
    read_program_kind,
    read_program_preflight,
)
from .contained_test_request import (
    AuthorizationPlan,
    PlanBudget,
    _names_pytest,
    _reject,
    authorization_plan,
    carried_receipt,
    check_receipt,
    directory_plan,
    receipt_route,
    wrapper_scope,
)
from .contained_test_request import read_contained_test_request as read_contained_test_request
from .contained_wrapper import (
    OutputFilter,
    anchored_sibling_root,
    bounded_output,
    peel_contained_wrapper,
    runs_from_workspace,
)
from .restricted_inline_eval import prepare_restricted_inline_eval, run_restricted_inline_eval
from .restricted_package_test import resolve_package_test
from .restricted_pytest import RestrictedPytestError, prepare_restricted_pytest, run_restricted_pytest
from .restricted_pytest_model import PYTEST_INVALID_COMMAND_REASON_CODE
from .restricted_workspace import receipt_matches
from .restricted_workspace_windows import chain_execution_budget, run_windows_chain, run_workspace_contained


@dataclass(slots=True)
class _Preparation:
    command: list[str] = field(default_factory=list)
    kind: str = ""
    prepared: Any = None
    profile: str | None = None
    directory: Path | None = None
    error: RestrictedPytestError | None = None
    receipt: object = None


class _Run(TypedDict):
    authorize: Callable[[dict[str, object]], object]
    timeout_seconds: int
    home_dir: Path | None
    merge_stderr: bool


def _drive(
    effect: Callable[[dict[str, Any]], dict[str, object]],
    current: Callable[[], object],
    *,
    execution_seconds: int = 0,
    **facts: object,
) -> str:
    from ..native_hook_direct import _DRIVER
    from ..native_runtime import native_runtime_status
    from ..native_stdio import driver_path, exchange

    deadline = time.monotonic() + 120
    path = driver_path(_DRIVER, deadline, native_runtime_status(deadline_monotonic=deadline))
    if path is None:
        raise _reject()
    answer = exchange(
        path,
        deadline + max(0, execution_seconds),
        _DRIVER,
        {"contained": facts},
        effect,
        propagate_callback_errors=True,
    )
    if not isinstance(answer, dict) or not isinstance(route := answer.get("route"), str):
        raise _reject(current())
    return route


def run_authorized_contained_test(
    payload: dict[str, object],
    *,
    workspace: Path,
    authorize: Callable[[dict[str, object]], object],
    timeout_seconds: int,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    merge_stderr: bool = False,
    wrapped: Mapping[str, object] | None = None,
    issued: Mapping[str, object] | None = None,
    _budget: PlanBudget | None = None,
) -> int:
    """Recheck native authority for the original input before protected execution.

    Keep the approved workspace for dependency resolution and recheck a
    peeled command in its run directory. A wrapped retry must still name
    the route, and an allowed core keeps its issued containment.
    """
    budget = _budget or PlanBudget()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        raise _reject()
    cwd = cwd or workspace
    original_input: dict[str, object] = dict(tool_input)
    text = tool_input["command"]
    refusals: list[RestrictedPytestError] = []
    receipt: object = None
    root = directory = workspace
    rooted: dict[str, object] = {}
    changed: dict[str, object] = {}
    status: int | None = None
    peeled: str | tuple[str, Path, OutputFilter | None] | None = None
    program: tuple[list[str], dict[str, str] | None, int | None, dict[str, object]] | None = None
    unreadable: Exception | None = None

    def entry(step: dict[str, Any]) -> dict[str, object]:
        nonlocal receipt, root, directory, rooted, changed, status, peeled, program, unreadable
        op = step["op"]
        result: dict[str, object] = {"ok": True}
        if op in ("receipt", "authorize", "route"):
            receipt = settled_authority(authorize, rooted if step.get("rooted") else payload)
            if op == "receipt":
                result["workspace"] = receipt_matches(receipt) and isinstance(receipt, Mapping)
            if op == "route":
                result["route"] = receipt_route(receipt)
        elif op == "chain" and isinstance(receipt, Mapping):
            status = run_windows_chain(
                payload,
                workspace=workspace,
                authorize=authorize,
                first_receipt=receipt,
                home_dir=home_dir,
                timeout_seconds=timeout_seconds,
                refusals=refusals,
            )
            result["ended"] = status is not None
        elif op == "directory":
            root, retry, rooted, changed = directory_plan(payload, receipt=receipt, workspace=workspace, home=home_dir)
            result["retry"] = retry
        elif op == "peel":
            try:
                peeled = (
                    peel_contained_wrapper(text, workspace=root, home=home_dir)
                    if step.get("rooted")
                    else peel_contained_wrapper(text, workspace=workspace, home=home_dir, cwd=cwd)
                )
                if isinstance(peeled, str):
                    result["shape"] = "projection"
                else:
                    result["shape"] = "wrapper" if peeled else "plain"
            except (OSError, RuntimeError, ValueError) as error:
                unreadable = error
                result["shape"] = "plain" if step.get("rooted") else "invalid"
        elif op == "scope" and isinstance(peeled, tuple):
            core, directory, _ = peeled
            root, action = wrapper_scope(
                text, core, directory, workspace=workspace, cwd=cwd, home=home_dir, receipt=receipt
            )
            result["action"] = action
        elif op == "sibling":
            sibling = anchored_sibling_root(text, workspace=workspace, cwd=cwd, home=home_dir)
            result["found"] = sibling is not None
            root = sibling or workspace
        elif op == "program":
            try:
                program = read_program_preflight(text)
            except (ValueError, RestrictedPytestError) as error:
                unreadable = error
            result.update(assignments=program is not None and program[1] is not None, core=bool(program and program[0]))
        else:
            raise _reject()
        return result

    windows = (
        sys.platform == "win32"
        and runs_from_workspace(tool_input, workspace)
        and runs_from_workspace({"cwd": str(cwd)}, workspace)
    )
    route = _drive(
        entry,
        lambda: receipt,
        phase="entry",
        execution_seconds=chain_execution_budget(timeout_seconds) if windows else 0,
        windows=windows,
        directory="cwd" in tool_input,
    )
    common = _Run(authorize=authorize, timeout_seconds=timeout_seconds, home_dir=home_dir, merge_stderr=merge_stderr)

    if route == "ended" and status is not None:
        return status
    if route in ("workspace", "root_workspace", "sibling_workspace", "scope_workspace") and isinstance(
        receipt, Mapping
    ):
        return run_workspace_contained(
            rooted if route == "root_workspace" else payload,
            workspace=workspace if route == "workspace" else root,
            cwd=cwd if route == "workspace" else root,
            first_receipt=receipt,
            refusals=refusals if route == "workspace" else None,
            **common,
        )
    if route == "invalid":
        if isinstance(unreadable, RestrictedPytestError):
            raise unreadable
        raise _reject(receipt) from unreadable
    if route in ("root", "changed"):
        return run_authorized_contained_test(
            rooted if route == "root" else changed,
            workspace=root if route == "root" else workspace,
            cwd=root if route == "root" else cwd,
            _budget=budget,
            **common,
        )
    if route == "project" and isinstance(peeled, str):
        return run_authorized_contained_test(
            {**payload, "tool_input": {**tool_input, "command": peeled}},
            workspace=workspace,
            cwd=cwd,
            _budget=budget,
            **common,
        )
    if route in ("wrapped", "core") and isinstance(peeled, tuple):
        core, directory, output = peeled
        common["merge_stderr"] = output is not None and output.merge_stderr
        with bounded_output(output):
            exit_code = run_authorized_contained_test(
                {**payload, "cwd": str(directory), "tool_input": {**tool_input, "command": core}},
                workspace=root,
                cwd=directory,
                wrapped=payload if route == "wrapped" else None,
                _budget=budget,
                **common,
            )
        status_line = output.status_line(exit_code) if output is not None else None
        if status_line is None:
            return exit_code if output is None else output.ended(exit_code)
        sys.stdout.write(status_line)
        sys.stdout.flush()
        return 0
    if route == "assign" and program is not None and program[1] is not None:
        with _assignments_applied(program[1]):
            literal = authorization_plan("literal", program[0], budget=budget)
            return run_authorized_contained_test(
                {**payload, "tool_input": {**tool_input, "command": literal.command}},
                workspace=workspace,
                cwd=cwd,
                wrapped=wrapped,
                issued=receipt if isinstance(receipt, Mapping) else None,
                _budget=budget,
                **common,
            )
    if route != "plan":
        raise _reject(None if route == "empty" else receipt)

    state = _Preparation(receipt=receipt)

    def plan(step: dict[str, Any]) -> dict[str, object]:
        nonlocal timeout_seconds
        op = step["op"]
        try:
            if op == "classify":
                timeout_seconds = common["timeout_seconds"] = step["timeout"]
                if program is None:
                    raise unreadable or _reject()
                state.kind = read_program_kind(program[0], program[3])
                state.command = program[0]
            elif op == "resolve":
                resolved = list(resolve_package_test(state.command, workspace=workspace, cwd=cwd))
                state.kind = read_program_kind(resolved, resolved=True)
                state.command = resolved
            elif op == "prepare" and step["kind"] == state.kind:
                if state.kind == "pytest":
                    prepare_restricted_pytest(
                        state.command, workspace=workspace, cwd=cwd, home_dir=home_dir, read_only_workspace=True
                    )
                else:
                    prepare = {
                        "inline_eval": prepare_restricted_inline_eval,
                        "node_tool": restricted_node_tool.prepare_restricted_node_tool,
                        "git": restricted_git.prepare_restricted_git,
                        "vitest": restricted_vitest.prepare_restricted_vitest,
                        "node_test": restricted_node_test.prepare_restricted_node_test,
                    }[state.kind]
                    state.prepared = prepare(state.command, workspace=workspace, cwd=cwd, home_dir=home_dir)
                    if state.prepared is None:
                        raise _reject()
                    if step["profile"]:
                        state.profile = state.prepared.profile_version
                    if step["directory"]:
                        state.directory = getattr(state.prepared, "cwd", None)
                return {"ok": True, "prepared": state.prepared is not None, "failed": False}
            else:
                raise _reject()
            return {"ok": True, "kind": state.kind}
        except RestrictedPytestError as error:
            state.error = error
            return {"ok": True, "failed": True}

    def verify(phase: str, argv: tuple[str, ...] = ()) -> str:
        response = state.receipt
        steps: AuthorizationPlan | None = None

        def effect(step: dict[str, Any]) -> dict[str, object]:
            nonlocal response, steps, argv
            op = step["op"]
            if op in ("classify", "resolve", "prepare"):
                return plan(step)
            if op == "fresh":
                state.receipt = settled_authority(authorize, payload)
                if step["carry"]:
                    state.receipt = carried_receipt(state.receipt, issued)
                response = state.receipt
                return {"ok": True, "workspace": isinstance(state.receipt, Mapping) and receipt_matches(state.receipt)}
            if op == "failure" and state.error is not None:
                invalid = state.error.reason_code == PYTEST_INVALID_COMMAND_REASON_CODE
                return {"ok": True, "invalid": invalid, "pytest": invalid and _names_pytest(state.command)}
            context = {
                "kind": state.kind,
                "profile": state.profile,
                "workspace": str(workspace),
                "cwd": str(cwd),
                "wrapped": wrapped is not None,
                "plan": str(state.directory) if isinstance(state.directory, Path) else None,
            }
            if op == "check":
                action = check_receipt(
                    state.kind,
                    state.profile,
                    state.command,
                    response,
                    role=step["role"],
                    mode=step["mode"],
                    issued=issued is not None,
                )
                return {"ok": True, "action": action}
            if op == "steps":
                operation = step["operation"]
                if operation == "literal":
                    steps = authorization_plan(operation, state.command, budget=budget)
                else:
                    if operation == "runner" and state.prepared is not None:
                        argv = state.prepared.command
                    steps = authorization_plan(operation, argv, budget=budget, **context)
                return {"ok": True, "count": len(steps.directories), "role": steps.role, "mode": steps.mode}
            if op == "budget":
                budget.remaining_deadline()
                return {"ok": True}
            if op == "live" and steps is not None:
                directory = steps.directories[step["index"]]
                retry = {**payload, "tool_input": {**original_input, "command": steps.command}}
                if directory is not None:
                    retry["cwd"] = directory
            elif op == "original" and wrapped is not None:
                retry = dict(wrapped)
            elif op == "anchor" and wrapped is not None and isinstance(original := wrapped.get("tool_input"), dict):
                anchor = authorization_plan("anchor", argv, budget=budget, **context)
                retry = {**wrapped, "tool_input": {**original, "command": anchor.command}}
            else:
                raise _reject()
            response = settled_authority(authorize, retry)
            if step.get("carry"):
                response = carried_receipt(response, issued)
            return {"ok": True}

        return _drive(
            effect,
            lambda: response,
            phase=phase,
            wrapped=wrapped is not None,
            timeout=timeout_seconds,
            clock=program[2] if program else None,
        )

    execution = verify("prepare")
    if execution == "workspace" and isinstance(state.receipt, Mapping):
        return run_workspace_contained(
            payload, workspace=workspace, cwd=cwd, first_receipt=state.receipt, refusals=refusals, **common
        )
    if state.error is not None:
        if execution == "planner_error":
            raise state.error
        raise _reject(state.receipt) from state.error

    def authorize_capability(argv: tuple[str, ...]) -> None:
        if verify("capability", argv) != "verified":
            raise _reject(state.receipt)

    if state.prepared is not None:
        if execution == "git" and state.kind == "git":
            return restricted_git.run_restricted_git(
                state.prepared, timeout_seconds=timeout_seconds, merge_stderr=merge_stderr
            )
        if execution == "profile" and state.kind in ("inline_eval", "node_tool"):
            execute = (
                run_restricted_inline_eval
                if state.kind == "inline_eval"
                else restricted_node_tool.run_restricted_node_tool
            )
            return execute(
                state.prepared,
                timeout_seconds=timeout_seconds,
                authorize_capability=authorize_capability,
                merge_stderr=merge_stderr,
            )
        if execution != "test" or state.kind not in ("vitest", "node_test"):
            raise _reject()
        run = (
            restricted_vitest.run_restricted_vitest
            if state.kind == "vitest"
            else restricted_node_test.run_restricted_node_test
        )
        return run(
            state.command,
            workspace=workspace,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            prepared_plan=state.prepared,
            authorize_capability=authorize_capability,
            merge_stderr=merge_stderr,
        )
    if execution != "pytest" or state.kind != "pytest":
        raise _reject()
    return run_restricted_pytest(
        state.command,
        workspace=workspace,
        cwd=cwd,
        home_dir=home_dir,
        timeout_seconds=timeout_seconds,
        read_only_workspace=True,
        merge_stderr=merge_stderr,
    )

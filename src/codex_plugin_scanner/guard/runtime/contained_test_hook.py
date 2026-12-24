"""Execution sink for native-required, read-only repository test runs."""

from __future__ import annotations

import shlex
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from ..native_restricted_pytest import contained_target
from . import restricted_git, restricted_node_test, restricted_node_tool, restricted_vitest
from .contained_authority import settled_authority
from .contained_command_prefix import (
    _assignments_applied,
    _peel_for_receipt,
    command_words,
    planned_route_argv,
    read_program_kind,
    read_program_preflight,
)
from .contained_command_prefix import _split_command_prefix as _split_command_prefix
from .contained_test_request import (
    _names_pytest,
    _reject,
    anchored_argv,
    carried_receipt,
    check_receipt,
    directory_plan,
    receipt_route,
)
from .contained_test_request import read_contained_test_request as read_contained_test_request
from .contained_wrapper import (
    anchored_sibling_root,
    bounded_output,
    nested_project_root,
    peel_contained_wrapper,
    peels_contained_wrapper,
    sibling_project_root,
)
from .restricted_inline_eval import prepare_restricted_inline_eval, run_restricted_inline_eval
from .restricted_package_test import resolve_package_test
from .restricted_pytest import RestrictedPytestError, prepare_restricted_pytest, run_restricted_pytest
from .restricted_pytest_model import (
    NODE_BUILD_OUTPUT_PROFILE_VERSION,
    PYTEST_INVALID_COMMAND_REASON_CODE,
)
from .restricted_pytest_validation import _path_is_within
from .restricted_workspace import receipt_matches, run_workspace_contained
from .restricted_workspace_windows import run_windows_chain


def _runs_from_workspace(tool_input: Mapping[str, object], workspace: Path) -> bool:
    """Whether the call starts in the workspace: no `cwd` argument, or that root."""
    directory = tool_input.get("cwd")
    if directory is None:
        return True
    try:
        return Path(str(directory)).resolve(strict=True) == workspace.resolve(strict=True)
    except OSError:
        return False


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
) -> int:
    """Recheck native authority for the original input before protected execution.

    Keep the approved workspace for dependency resolution and recheck a
    peeled command in its run directory. A wrapped retry must still name
    the route, and an allowed core keeps its issued containment.
    """
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        raise _reject()
    if cwd is None:
        cwd = workspace
    if (
        sys.platform == "win32"
        and _runs_from_workspace(tool_input, workspace)
        and _runs_from_workspace({"cwd": str(cwd)}, workspace)
    ):
        # An AppContainer needs a native step plan because it has no shell.
        first = settled_authority(authorize, payload)
        if receipt_matches(first) and isinstance(first, Mapping):
            stepped = run_windows_chain(
                payload,
                workspace=workspace,
                authorize=authorize,
                first_receipt=first,
                home_dir=home_dir,
                timeout_seconds=timeout_seconds,
            )
            if stepped is not None:
                return stepped
    if "cwd" in tool_input:
        receipt = settled_authority(authorize, payload)
        if (route := receipt_route(receipt)) not in ("workspace", "contained"):
            raise _reject(receipt)
        root, bounded, rooted, changed = directory_plan(payload, workspace=workspace, home=home_dir)
        if route == "workspace":
            # Reauthorize the rooted call before falling back to the explicit directory change.
            first = settled_authority(authorize, rooted) if bounded else None
            if receipt_matches(first) and isinstance(first, Mapping):
                rooted_input = rooted["tool_input"]
                command = str(rooted_input["command"]) if isinstance(rooted_input, dict) else None
                if command is not None and (
                    contained_target(command, cwd=root, home_dir=home_dir) is not None
                    or peels_contained_wrapper(command, workspace=root, home=home_dir)
                ):
                    # Reapply wrapper planning to the rooted call without its cwd argument.
                    return run_authorized_contained_test(
                        rooted,
                        workspace=root,
                        authorize=authorize,
                        timeout_seconds=timeout_seconds,
                        cwd=root,
                        home_dir=home_dir,
                        merge_stderr=merge_stderr,
                    )
                return run_workspace_contained(
                    rooted,
                    workspace=root,
                    cwd=root,
                    authorize=authorize,
                    first_receipt=first,
                    home_dir=home_dir,
                    timeout_seconds=timeout_seconds,
                    merge_stderr=merge_stderr,
                )
        return run_authorized_contained_test(
            changed,
            workspace=workspace,
            authorize=authorize,
            timeout_seconds=timeout_seconds,
            cwd=cwd,
            home_dir=home_dir,
            merge_stderr=merge_stderr,
        )

    projected = contained_target(tool_input["command"], cwd=cwd, home_dir=home_dir)
    if projected is not None:
        # A trailing group runs the command list inside it, and a virtualenv
        # activation hands its verdict to the command after it; the pre-tool
        # pass answered for that command. The call as issued must carry the
        # receipt; the projected command is then re-authorized on its own and
        # planned from the text the answer named.
        receipt = settled_authority(authorize, payload)
        if receipt_route(receipt) not in ("workspace", "contained"):
            raise _reject(receipt)
        return run_authorized_contained_test(
            {**payload, "tool_input": {**tool_input, "command": projected}},
            workspace=workspace,
            authorize=authorize,
            timeout_seconds=timeout_seconds,
            cwd=cwd,
            home_dir=home_dir,
            merge_stderr=merge_stderr,
        )

    def run_workspace(receipt: object, route: str | None = None) -> int | None:
        """Run in the workspace sandbox when Rust issued that profile, else None."""
        matches = receipt_matches(receipt) if route is None else route == "workspace"
        if not matches or not isinstance(receipt, Mapping):
            return None
        return run_workspace_contained(
            payload,
            workspace=workspace,
            cwd=cwd,
            authorize=authorize,
            first_receipt=receipt,
            home_dir=home_dir,
            timeout_seconds=timeout_seconds,
            merge_stderr=merge_stderr,
        )

    try:
        peeled = peel_contained_wrapper(tool_input["command"], workspace=workspace, home=home_dir, cwd=cwd)
    except (OSError, RuntimeError, ValueError) as error:
        # Pipelines and lists the wrapper cannot peel (`| sort`, `&&`) still
        # run as issued when Rust chose the workspace sandbox for them.
        receipt = settled_authority(authorize, payload)
        exit_code = run_workspace(receipt)
        if exit_code is None:
            raise _reject(receipt) from error
        return exit_code
    if peeled is not None:
        # The wrapped original must carry the receipt; the core is then
        # re-authorized in its resolved directory by the recursive call.
        receipt = settled_authority(authorize, payload)
        if (route := receipt_route(receipt)) not in ("workspace", "contained"):
            raise _reject(receipt)
        core, directory, output = peeled
        # A call with no `cwd` of its own is asked from the workspace, so
        # asking it again as issued asks from the session folder either way.
        inside = _path_is_within(directory, workspace.resolve(strict=True))
        # Only the workspace sandbox is rooted at one project of the session folder.
        # A read-only test run keeps the session folder, as its receipt was given for.
        nested = (
            nested_project_root(tool_input["command"], workspace=workspace, home=home_dir)
            if route == "workspace" and inside and directory != workspace.resolve(strict=True)
            else None
        )
        if nested is not None:
            workspace, inside = nested, False
        elif not inside:
            sibling = sibling_project_root(directory, home=home_dir)
            if sibling is None:
                raise _reject()
            workspace = sibling
        if directory != workspace.resolve(strict=True) and route == "workspace" and isinstance(receipt, Mapping):
            # The workspace sandbox starts only at its root, where Rust
            # classified the whole text, so the `cd` runs inside it as issued.
            return run_workspace_contained(
                payload,
                workspace=workspace,
                cwd=workspace,
                authorize=authorize,
                first_receipt=receipt,
                home_dir=home_dir,
                timeout_seconds=timeout_seconds,
                merge_stderr=merge_stderr,
            )
        with bounded_output(output):
            exit_code = run_authorized_contained_test(
                {**payload, "cwd": str(directory), "tool_input": {**tool_input, "command": core}},
                workspace=workspace,
                authorize=authorize,
                timeout_seconds=timeout_seconds,
                cwd=directory,
                home_dir=home_dir,
                merge_stderr=output is not None and output.merge_stderr,
                wrapped=payload if inside else None,
            )
        status_line = output.status_line(exit_code) if output is not None else None
        if status_line is None:
            # The shell reached no echo, so the command ends on the status the
            # run itself reached, which after a bounded filter is the filter's
            # and after a chain its last stage's.
            return exit_code if output is None else output.ended(exit_code)
        # The shell's status is the echo's own.
        sys.stdout.write(status_line)
        sys.stdout.flush()
        return 0

    anchored = anchored_sibling_root(tool_input["command"], workspace=workspace, cwd=cwd, home=home_dir)
    receipt = settled_authority(authorize, payload) if anchored is not None else None
    if anchored is not None and receipt_matches(receipt) and isinstance(receipt, Mapping):
        # An absolute script in a sibling repository runs from that root, as
        # after `cd <root> &&`; any other receipt takes the paths below.
        return run_workspace_contained(
            payload,
            workspace=anchored,
            cwd=anchored,
            authorize=authorize,
            first_receipt=receipt,
            home_dir=home_dir,
            timeout_seconds=timeout_seconds,
            merge_stderr=merge_stderr,
        )
    words: list[str] | None = None
    unreadable: Exception | None = None
    try:
        # One reading serves both the receipt peel below and the planner split
        # further down: the text between them does not change, and every
        # resident round trip here is on the hook's hot path.
        words = command_words(tool_input["command"])
    except (ValueError, RestrictedPytestError) as error:
        unreadable = error
    if words is None:
        # A transport failure, or a resident too old to know the operation,
        # leaves the command unread: nothing is peeled, no receipt is drawn
        # over words native authority never gave, and the command goes on to
        # the guarded planner block, which answers that failure the way it
        # answers one from `run_prefix_peel`.
        core, assignments, dropped = [], {}, False
    else:
        try:
            core, assignments, dropped = _peel_for_receipt(words)
        except (ValueError, RestrictedPytestError):
            core, assignments, dropped = [], {}, False
    if assignments or dropped:
        # Like a wrapper: the original carries the receipt, then the core is
        # authorized again and runs with the assignments exported (a dropped
        # data setting too). A workspace receipt runs the original as issued.
        receipt = settled_authority(authorize, payload)
        route = receipt_route(receipt)
        exit_code = run_workspace(receipt, route)
        if exit_code is not None:
            return exit_code
        if not core or route != "contained":
            raise _reject(receipt if core else None)
        with _assignments_applied(assignments):
            return run_authorized_contained_test(
                {**payload, "tool_input": {**tool_input, "command": shlex.join(core)}},
                workspace=workspace,
                authorize=authorize,
                timeout_seconds=timeout_seconds,
                cwd=cwd,
                home_dir=home_dir,
                merge_stderr=merge_stderr,
                issued=receipt if isinstance(receipt, Mapping) else None,
            )

    planned_command: list[str] | None = None
    try:
        # Both the words and the split are native authority's reading. A
        # command it could not read raises here, and the handler below answers
        # that the way it answers an unreadable split: only a live workspace
        # receipt still runs the command.
        if words is None:
            raise unreadable or _reject()
        # Native authority reads a system `timeout` and each launcher it
        # knows through to the program they run, so the planners below are
        # handed that program. A clock still bounds this run: it only ever
        # shortens the deadline.
        command, clock, classification = read_program_preflight(words)
        if clock is not None:
            timeout_seconds = min(timeout_seconds, clock)

        kinds = read_program_kind(command, classification)
        package_test = kinds["package_test"]
        if package_test:
            command = list(resolve_package_test(command, workspace=workspace, cwd=cwd))
            kinds = read_program_kind(command)
        planned_command = command
        inline_eval, node_test, vitest, git, node_tool = (
            kinds[key] for key in ("inline_eval", "node_test", "vitest", "git", "node_tool")
        )
        inline_plan = node_tool_plan = git_plan = vitest_plan = node_test_plan = None
        if inline_eval:
            inline_plan = prepare_restricted_inline_eval(command, workspace=workspace, cwd=cwd, home_dir=home_dir)
        elif node_tool:
            node_tool_plan = restricted_node_tool.prepare_restricted_node_tool(
                command, workspace=workspace, cwd=cwd, home_dir=home_dir
            )
        elif git:
            git_plan = restricted_git.prepare_restricted_git(command, workspace=workspace, cwd=cwd, home_dir=home_dir)
        elif vitest:
            vitest_plan = restricted_vitest.prepare_restricted_vitest(
                command, workspace=workspace, cwd=cwd, home_dir=home_dir
            )
        elif node_test:
            node_test_plan = restricted_node_test.prepare_restricted_node_test(
                command, workspace=workspace, cwd=cwd, home_dir=home_dir
            )
        else:
            prepare_restricted_pytest(
                command,
                workspace=workspace,
                cwd=cwd,
                home_dir=home_dir,
                read_only_workspace=True,
            )
    except RestrictedPytestError as error:
        # The read-only planners reject the mutating shapes (`git add && git
        # commit`, `node -e`, `./todo.py`) that Rust sends to the workspace
        # sandbox. Only a live workspace receipt runs them; anything else fails.
        receipt = settled_authority(authorize, payload)
        exit_code = run_workspace(receipt)
        if exit_code is None:
            # This planner is the last shape tried. Its "accepts only a pytest
            # executable" message would point at an invocation that was never
            # in the command, so a command that did not name pytest reports
            # the authorization that failed. A command that did name pytest
            # keeps the planner error, including a refused flag or argument.
            if error.reason_code == PYTEST_INVALID_COMMAND_REASON_CODE and not _names_pytest(planned_command):
                raise _reject(receipt) from error
            raise
        return exit_code
    # Authorize after planning so the live decision follows every file the
    # planner read. Rust may still pick the workspace sandbox for this shape.
    receipt = carried_receipt(settled_authority(authorize, payload), issued)
    exit_code = run_workspace(receipt)
    if exit_code is not None:
        return exit_code
    # Native authority names the receipt this planned run must carry, from the
    # same reason table the hook renders receipts with. A run the workspace
    # sandbox took never needs it, so it is asked only once that sandbox declines.
    if inline_plan is not None:
        kind, plan_profile = "inline_eval", inline_plan.profile_version
    elif node_tool_plan is not None:
        kind, plan_profile = "node_tool", node_tool_plan.profile_version
    elif git:
        kind, plan_profile = "git", None
    elif vitest:
        kind, plan_profile = "vitest", None
    elif node_test:
        kind, plan_profile = "node_test", None
    else:
        kind, plan_profile = "pytest", None

    def check(response: object, role: str = "planned") -> str:
        return check_receipt(kind, plan_profile, command, response, role=role)

    role = "package" if package_test else "planned"
    outcome = check(receipt, role)
    if wrapped is not None and outcome == "retry_wrapped":
        receipt = settled_authority(authorize, dict(wrapped))
        outcome = check(receipt, role)
    if outcome != "accept":
        raise _reject(receipt)
    if package_test:
        underlying = {**payload, "tool_input": {**tool_input, "command": shlex.join(command)}}
        underlying_receipt = settled_authority(authorize, underlying)
        if check(underlying_receipt) != "accept":
            raise _reject(underlying_receipt)

    def authorize_capability(argv: tuple[str, ...]) -> None:
        capability = {**payload, "tool_input": {**tool_input, "command": shlex.join(argv)}}
        # The approved workspace root stays in scope so a subdirectory cannot shed its denies.
        build = node_tool_plan is not None and node_tool_plan.profile_version == NODE_BUILD_OUTPUT_PROFILE_VERSION
        transform_plan = vitest_plan or (node_tool_plan if build else None)
        contexts = (workspace, cwd, *((transform_plan.cwd,) if transform_plan is not None else ()))
        for directory in dict.fromkeys(contexts):
            response = settled_authority(authorize, {**capability, "cwd": str(directory)})
            if check(response, "capability") != "accept":
                raise _reject(response)

    # No shell and no unsandboxed retry: the required profile is the actual sink.
    if inline_plan is not None:
        routed = shlex.join(planned_route_argv(inline_plan.command))
        underlying = {**payload, "tool_input": {**tool_input, "command": routed}}
        underlying_receipt = carried_receipt(settled_authority(authorize, underlying), issued)
        if check(underlying_receipt) != "accept":
            raise _reject(underlying_receipt)
        return run_restricted_inline_eval(
            inline_plan,
            timeout_seconds=timeout_seconds,
            authorize_capability=authorize_capability,
            merge_stderr=merge_stderr,
        )
    if node_tool_plan is not None:
        planned = shlex.join(node_tool_plan.command)
        underlying = {**payload, "tool_input": {**tool_input, "command": planned}}
        underlying_receipt = settled_authority(authorize, underlying)
        outcome = check(underlying_receipt)
        if wrapped is not None and outcome == "retry_wrapped":
            # Asked from the session folder, so each relative operand is
            # spelled from the folder the run starts in: the answer then
            # reads the same entry and configuration the run uses.
            issued_input = wrapped.get("tool_input")
            if isinstance(issued_input, dict):
                anchored = shlex.join(anchored_argv(node_tool_plan.command, Path(node_tool_plan.cwd)))
                underlying_receipt = settled_authority(
                    authorize, {**wrapped, "tool_input": {**issued_input, "command": anchored}}
                )
                outcome = check(underlying_receipt)
        if outcome != "accept":
            raise _reject(underlying_receipt)
        return restricted_node_tool.run_restricted_node_tool(
            node_tool_plan,
            timeout_seconds=timeout_seconds,
            authorize_capability=authorize_capability,
            merge_stderr=merge_stderr,
        )
    if git_plan is not None:
        return restricted_git.run_restricted_git(git_plan, timeout_seconds=timeout_seconds, merge_stderr=merge_stderr)
    if vitest_plan is not None:
        # Check the resolved Node/script action too: wrapper consent must not
        # override an extension deny for the underlying executable.
        underlying = {**payload, "tool_input": {**tool_input, "command": shlex.join(vitest_plan.command)}}
        # Selecting another directory cannot shed the original project's denies.
        for directory in dict.fromkeys((workspace, cwd, vitest_plan.cwd)):
            directory_receipt = settled_authority(authorize, {**underlying, "cwd": str(directory)})
            if check(directory_receipt) != "accept":
                raise _reject(directory_receipt)
        return restricted_vitest.run_restricted_vitest(
            command,
            workspace=workspace,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            prepared_plan=vitest_plan,
            authorize_capability=authorize_capability,
            merge_stderr=merge_stderr,
        )
    if node_test_plan is not None:
        routed = shlex.join(planned_route_argv(node_test_plan.command))
        underlying = {**payload, "tool_input": {**tool_input, "command": routed}}
        underlying_receipt = settled_authority(authorize, underlying)
        if check(underlying_receipt) != "accept":
            raise _reject(underlying_receipt)
        return restricted_node_test.run_restricted_node_test(
            command,
            workspace=workspace,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            prepared_plan=node_test_plan,
            authorize_capability=authorize_capability,
            merge_stderr=merge_stderr,
        )
    return run_restricted_pytest(
        command,
        workspace=workspace,
        cwd=cwd,
        home_dir=home_dir,
        timeout_seconds=timeout_seconds,
        read_only_workspace=True,
        merge_stderr=merge_stderr,
    )

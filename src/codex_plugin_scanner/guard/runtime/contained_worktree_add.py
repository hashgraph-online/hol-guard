"""Create a linked worktree, then run the checks the same command names in it.

Rust answers `git worktree add <checkout> && cd <checkout> && <checks>` with
the workspace sandbox and the worktree reason only when the add passes as a
command of its own and the checks would pass, or run contained, from the
repository root the checkout copies. The checkout does not exist until the add
runs, so the sandbox cannot take the chain whole. The sink proves the add
again and runs it directly, then judges `cd <checkout> && <checks>` once more
against the real checkout: it runs directly when it passes on its own, and
otherwise goes to the ordinary contained route, which judges it again. Nothing
in the checkout runs unless that judgement holds.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from ..native_contained_wrapper_plan import native_contained_wrapper_plan
from ..native_restricted_pytest import restricted_native
from .contained_authority import settled_authority
from .contained_test_request import workspace_evidence
from .host_steps import run_on_host
from .restricted_pytest_model import PYTEST_INVALID_COMMAND_REASON_CODE, RestrictedPytestError


def _reject(message: str) -> RestrictedPytestError:
    return RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, message)


def sandbox_shell() -> list[str]:
    """The words the workspace sandbox puts before a text; on Linux Rust names a bash it trusts."""
    if sys.platform != "linux":
        return ["/bin/sh", "-c"]
    return [str(word) for word in restricted_native("workspace_shell", {}, list)]


def worktree_add_parts(command: str, *, workspace: Path, home: Path | None) -> tuple[str, str, Path | None] | None:
    """The add, the `cd <checkout> && <checks>` after it, and the checkout, as Rust read them."""
    answer = native_contained_wrapper_plan(command, workspace=workspace, cwd=workspace, home=home)
    parts = answer.get("worktree_add")
    if not isinstance(parts, Mapping):
        return None
    add, entered, checkout = parts.get("add"), parts.get("entered"), parts.get("checkout")
    if not isinstance(add, str) or not isinstance(entered, str) or not add or not entered:
        return None
    # Rust leaves the checkout out when the spelling names a home it was not
    # given; the sink then has no directory to keep out of the run.
    return add, entered, Path(checkout) if isinstance(checkout, str) and checkout else None


def run_worktree_add(
    payload: dict[str, object],
    *,
    workspace: Path,
    authorize: Callable[[dict[str, object]], object],
    first_receipt: Mapping[str, object],
    home_dir: Path | None,
    timeout_seconds: int,
    merge_stderr: bool,
) -> int:
    """Run the proven add on the host, then the rest in the new checkout as judged again."""
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        raise _reject("Invalid workspace sandbox request.")
    if sys.platform not in {"darwin", "linux"}:
        raise _reject("Guard creates a worktree before contained checks only on macOS and Linux.")
    try:
        parts = worktree_add_parts(tool_input["command"], workspace=workspace, home=home_dir)
    except (OSError, RuntimeError, ValueError) as error:
        raise _reject("Guard could not split this command again; nothing ran.") from error
    if parts is None:
        raise _reject("Guard could not split this command again; nothing ran.")
    add, entered, checkout = parts
    if checkout is None:
        raise _reject("Guard could not read the new checkout from this command; nothing ran.")
    # The chain must still carry the receipt it was routed here with.
    if workspace_evidence("recheck", settled_authority(authorize, payload), first=first_receipt) != "same":
        raise _reject("The command evidence changed before launch.")
    if (
        workspace_evidence(
            "host", settled_authority(authorize, {**payload, "tool_input": {**tool_input, "command": add}})
        )
        != "allow"
    ):
        raise _reject("Guard could not prove the `git worktree add` again; nothing ran.")
    shell = sandbox_shell()
    exit_code = run_on_host(
        add,
        shell=shell,
        cwd=workspace,
        workspace=workspace,
        timeout_seconds=timeout_seconds,
        merge_stderr=merge_stderr,
        label="The `git worktree add`",
        excluded=(checkout,),
    )
    if exit_code != 0:
        return exit_code
    rest = {**payload, "tool_input": {**tool_input, "command": entered}}
    try:
        if workspace_evidence("host", settled_authority(authorize, rest)) == "allow":
            return run_on_host(
                entered,
                shell=shell,
                cwd=workspace,
                workspace=workspace,
                timeout_seconds=timeout_seconds,
                merge_stderr=merge_stderr,
                label="The rest of the command",
                excluded=(checkout,),
            )
        # Imported here: the contained route imports the sink that calls this.
        from .contained_test_hook import run_authorized_contained_test

        return run_authorized_contained_test(
            rest,
            workspace=workspace,
            authorize=authorize,
            timeout_seconds=timeout_seconds,
            cwd=workspace,
            home_dir=home_dir,
            merge_stderr=merge_stderr,
        )
    except RestrictedPytestError as error:
        raise RestrictedPytestError(
            error.reason_code,
            f"{error} The worktree was created first; run `{entered}` as a command of its own to retry the rest.",
            exit_code=error.exit_code,
        ) from error

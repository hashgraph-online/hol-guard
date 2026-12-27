"""Run a confidently parsed local command in the workspace sandbox profile."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from ..native_restricted_pytest import restricted_native
from .contained_authority import settled_authority
from .contained_denial_note import denial_note
from .contained_test_request import receipt_route, workspace_evidence
from .contained_worktree_add import run_worktree_add
from .git_execution_safety import trusted_git_binary_for_cwd
from .host_steps import run_on_host
from .restricted_pytest_model import (
    _DEFAULT_TIMEOUT_SECONDS,
    PYTEST_INVALID_COMMAND_REASON_CODE,
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
    RestrictedPytestError,
)
from .restricted_pytest_sandbox import (
    _restricted_environment,
    _run_backend_process,
    link_private_caches,
)
from .restricted_workspace_git_links import GitDataWatch, watched_git_data
from .restricted_workspace_grant_lookup import (
    contained_guard_home,
    decided_grant,
    expected_grant,
    granted_denial_note,
    link_state_dir,
    require_unchanged,
)
from .restricted_workspace_grants import PLAN_FIELDS, ExpectedGrant, grant_script_roots, read_grants_valid

WORKSPACE_REASON = "native_workspace_containment_required"
WORKSPACE_PROFILE = "workspace-contained-v1"
_IDENTITY_KEYS = {"user.name": "NAME", "user.email": "EMAIL"}
_BACKENDS = {"darwin": "macos-seatbelt", "linux": "linux-bubblewrap"}
# The words before the text, as the native planner spells them on each backend.
_SHELLS = {
    "macos-seatbelt": (["/bin/sh", "-c"],),
    "linux-bubblewrap": (["/bin/bash", "--posix", "-c"], ["/usr/bin/bash", "--posix", "-c"]),
}
# The Linux overlay probe proves this filesystem, so overlays live here too.
_OVERLAY_PARENT = "/tmp"
_BOOTSTRAP_SECONDS = 30


def receipt_matches(receipt: object) -> bool:
    """Whether `receipt` is a live workspace-sandbox requirement."""
    return receipt_route(receipt) == "workspace"


def _host_backend() -> str | None:
    return _BACKENDS.get(sys.platform)


def _reject(message: str) -> RestrictedPytestError:
    return RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, message)


def _checks(command: str, suffix: object) -> str | None:
    """The checks that `command` runs before `&& suffix`, as Rust split it."""
    body = command.strip()
    if not isinstance(suffix, str) or not suffix or not body.endswith(suffix):
        return None
    head = body[: len(body) - len(suffix)].rstrip()
    if not head.endswith("&&"):
        return None
    return head[:-2].rstrip() or None


def _validated_plan(
    plan: object,
    command: str,
    workspace: Path,
    *,
    publish: bool = False,
    grant: ExpectedGrant | None = None,
    home: Path | None = None,
) -> dict[str, object]:
    # A base plan without a decided grant; with one, a plan widened by exactly it.
    if not isinstance(plan, dict) or set(plan) != PLAN_FIELDS:
        raise _reject("Invalid workspace sandbox plan.")
    scripts = grant_script_roots(plan, grant)
    if scripts is None:
        raise _reject("Invalid workspace sandbox plan.")
    argv = plan["command"]
    shell, script = (argv[:-1], argv[-1]) if isinstance(argv, list) and argv else ([], None)
    prefix = plan["prefix_command"]
    if publish:
        checks = _checks(command, plan["native_suffix"])
        if checks is None or prefix is not None or plan["bootstrap_git"] is not None:
            raise _reject("The workspace sandbox plan does not match the authorized command.")
        command = checks
    elif plan["native_suffix"] is not None:
        raise _reject("The workspace sandbox plan does not match the authorized command.")
    if (
        plan["backend"] != _host_backend()
        or not isinstance(script, str)
        or shell not in _SHELLS.get(plan["backend"], ())
        or plan["command_sha256"] != hashlib.sha256(script.encode()).hexdigest()
        or not (script == command if plan["bootstrap_git"] is None else command.endswith(script))
        or not (
            prefix is None
            or (
                isinstance(prefix, str)
                and plan["bootstrap_git"] is not None
                and command.startswith(prefix)
                and len(prefix) + len(script) < len(command)
            )
        )
        or Path(str(plan["workspace"])) != workspace.resolve(strict=True)
        or plan["allowed_executables"] != []
        or not read_grants_valid(scripts, command, workspace=workspace.resolve(strict=True), home=home)
        or not (plan["linked_git"] is None or _linked_git(plan["linked_git"]))
    ):
        raise _reject("The workspace sandbox plan does not match the authorized command.")
    return plan


def _linked_git(value: object) -> dict[str, str] | None:
    """A linked worktree's shared `.git` and admin entry, as the plan names them."""
    if (
        isinstance(value, dict)
        and set(value) == {"common", "admin"}
        and all(isinstance(item, str) and Path(item).is_absolute() for item in value.values())
    ):
        return value
    return None


def _plan_paths(value: object) -> list[Path]:
    if not isinstance(value, list):
        raise _reject("Invalid workspace sandbox plan.")
    return [Path(str(item)) for item in value]


def _identity(cwd: Path, git: Path) -> dict[str, str]:
    """Author and committer from the host's global Git configuration."""
    result: dict[str, str] = {}
    for key, part in _IDENTITY_KEYS.items():
        completed = subprocess.run(
            [str(git), "config", "--global", "--get", key],
            cwd=cwd,
            env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "GIT_CONFIG_NOSYSTEM": "1"},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        value = completed.stdout.strip()
        if completed.returncode == 0 and value and "\n" not in value and "\0" not in value:
            result[f"GIT_AUTHOR_{part}"] = value
            result[f"GIT_COMMITTER_{part}"] = value
    return result


def _bootstrap_init(arguments: object, *, workspace: Path, private_root: Path) -> None:
    """Run `git init` outside the sandbox: it rewrites the write-denied `.git/config`."""
    if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
        raise _reject("Invalid workspace sandbox bootstrap.")
    git = trusted_git_binary_for_cwd(workspace)
    if git is None or (workspace / ".git").is_symlink() or (workspace / ".git").exists():
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Git initialization is unavailable.")
    template = private_root / "template"
    template.mkdir(mode=0o700)
    home = private_root / "init-home"
    home.mkdir(mode=0o700)
    completed = subprocess.run(
        [str(git), "init", f"--template={template}", *arguments],
        cwd=workspace,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=_BOOTSTRAP_SECONDS,
        check=False,
    )
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    if completed.returncode != 0:
        raise RestrictedPytestError(
            "pytest_restricted_git_init_failed", "git init failed.", exit_code=completed.returncode
        )


def run_workspace_contained(
    payload: dict[str, object],
    *,
    workspace: Path,
    cwd: Path,
    authorize: Callable[[dict[str, object]], object],
    first_receipt: Mapping[str, object],
    home_dir: Path | None = None,
    timeout_seconds: int = _DEFAULT_TIMEOUT_SECONDS,
    merge_stderr: bool = False,
) -> int:
    """Run the authorized command in `workspace-contained-v1`, with no fallback."""
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        raise _reject("Invalid workspace sandbox request.")
    command = tool_input["command"]
    first_receipt = dict(first_receipt)
    chain = workspace_evidence("chain", first_receipt)
    if chain not in ("sandbox", "publish", "worktree"):
        raise _reject("Invalid workspace sandbox request.")
    publish = chain == "publish"
    if cwd.resolve(strict=True) != workspace.resolve(strict=True):
        raise _reject("The workspace sandbox runs only from the workspace root.")
    if chain == "worktree":
        return run_worktree_add(
            payload,
            workspace=workspace,
            authorize=authorize,
            first_receipt=first_receipt,
            home_dir=home_dir,
            timeout_seconds=timeout_seconds,
            merge_stderr=merge_stderr,
        )
    home = home_dir or Path.home()
    grant = None if publish else decided_grant(command, workspace=workspace, home=home)
    prepare: dict[str, object] = {
        "text": command,
        "workspace": workspace,
        "cwd": cwd,
        "platform": sys.platform,
        "home": home,
        # The resident's own environment is not what a later host Git sees.
        "git_environment": {
            name: value
            for name, value in os.environ.items()
            if name.startswith("GIT_CONFIG") or name == "XDG_CONFIG_HOME"
        },
        "publish_suffix": publish,
    }
    if grant is not None:
        prepare["grant"] = grant.prepare_input()
    expected = None if grant is None else expected_grant(grant, home)
    plan = _validated_plan(
        restricted_native("prepare_workspace_contained", prepare, dict),
        command,
        workspace,
        publish=publish,
        grant=expected,
        home=home,
    )
    # A second receipt taken after planning must still bind the same evidence.
    second = settled_authority(authorize, payload)
    result = workspace_evidence("recheck", second, first=first_receipt)
    if result == "reject":
        raise _reject("Guard could not re-authorize this workspace sandbox execution.")
    if result != "same":
        raise _reject("The command evidence changed before launch.")
    if not publish:
        require_unchanged(grant, command, workspace=workspace, home=home, expected=expected)
    sandbox_command = plan["command"]
    prefix = plan["prefix_command"]
    if not isinstance(sandbox_command, list):
        raise _reject("Invalid workspace sandbox plan.")
    sandbox_argv = [str(item) for item in sandbox_command]
    exec_roots = _plan_paths(plan["exec_roots"])
    read_files = _plan_paths(plan["read_only_roots"])
    write_denials = _plan_paths(plan["write_denials"])
    # The native backends hide a Guard home that sits inside the workspace,
    # and the overlay refuses any change under it, as the native sink does.
    guard_home = contained_guard_home()
    hidden_home: dict[str, object] = {} if guard_home is None else {"guard_home": guard_home}
    if guard_home is not None and guard_home.is_relative_to(workspace.resolve(strict=True)):
        write_denials.append(guard_home)
    with tempfile.TemporaryDirectory(prefix="hol-guard-workspace-") as temporary_directory:
        private_root = Path(temporary_directory).resolve()
        private_home = private_root / "home"
        private_tmp = private_root / "tmp"
        private_home.mkdir(mode=0o700)
        private_tmp.mkdir(mode=0o700)
        link_state_dir(private_home, plan, expected)
        link_private_caches(private_tmp, exec_roots)

        git_data = GitDataWatch()

        def contained(argv_to_run: list[str]) -> int:
            launch_env = _restricted_environment(
                os.environ,
                workspace=workspace,
                cwd=cwd,
                private_home=private_home,
                private_tmp=private_tmp,
                allowed_executables=(),
            )
            empty_config = private_root / "gitconfig"
            empty_config.write_text("", encoding="utf-8")
            launch_env["PATH"] = str(plan["sandbox_path"])
            launch_env["GIT_CONFIG_NOSYSTEM"] = "1"
            launch_env["GIT_CONFIG_GLOBAL"] = str(empty_config)
            launch_env["GIT_TERMINAL_PROMPT"] = "0"
            git = trusted_git_binary_for_cwd(workspace)
            if git is not None:
                launch_env.update(_identity(workspace, git))
            if plan["backend"] == "linux-bubblewrap":
                return _run_overlay(
                    plan,
                    workspace=workspace,
                    private_root=private_root,
                    exec_roots=exec_roots,
                    read_files=read_files,
                    write_denials=write_denials,
                    command=argv_to_run,
                    env=launch_env,
                    timeout_seconds=timeout_seconds,
                    merge_stderr=merge_stderr,
                    hidden_home=hidden_home,
                )
            with watched_git_data(git_data, plan, workspace=workspace, guard_home=guard_home) as box_marks:
                profile = restricted_native(
                    "macos_profile",
                    {
                        "profile_version": plan["profile_version"],
                        "capabilities": plan["capabilities"],
                        "home": home,
                        "workspace": workspace,
                        "cwd": cwd,
                        "private_root": private_root,
                        "allowed_executables": [],
                        "read_only_roots": read_files,
                        "output_roots": [],
                        "exec_roots": exec_roots,
                        "write_denials": write_denials,
                        "linked_git": plan["linked_git"],
                        "command": argv_to_run,
                        "backend_executable": Path(str(plan["backend_executable"])),
                        **hidden_home,
                        **box_marks,
                    },
                    str,
                )
                argv = [str(plan["backend_executable"]), "-p", profile, "--", *argv_to_run]
                return _run_backend_process(
                    argv,
                    env=launch_env,
                    timeout_seconds=timeout_seconds,
                    cwd=cwd,
                    merge_stderr=merge_stderr,
                    write_denial_note=granted_denial_note(grant),
                )

        if isinstance(prefix, str):
            # `prefix && git init && rest`: a failed prefix ends the command.
            exit_code = contained([*sandbox_argv[:-1], prefix])
            if exit_code != 0:
                return exit_code
        if plan["bootstrap_git"] is not None:
            git_data.require()
            _bootstrap_init(plan["bootstrap_git"], workspace=workspace, private_root=private_root)
            if not sandbox_argv[-1]:
                return 0
        exit_code = contained(sandbox_argv)
    suffix = plan["native_suffix"]
    if exit_code != 0 or not isinstance(suffix, str):
        return exit_code
    git_data.require()
    return _run_publish_steps(
        payload,
        suffix,
        shell=sandbox_argv[:-1],
        workspace=workspace,
        authorize=authorize,
        timeout_seconds=timeout_seconds,
        merge_stderr=merge_stderr,
    )


def _run_publish_steps(
    payload: dict[str, object],
    suffix: str,
    *,
    shell: list[str],
    workspace: Path,
    authorize: Callable[[dict[str, object]], object],
    timeout_seconds: int,
    merge_stderr: bool,
) -> int:
    """Run the Git steps after the contained checks, once Guard proves them again.

    The checks may have changed the repository, so the steps are judged on
    their own now rather than trusting the verdict taken before the checks ran.
    They run outside the sandbox because a push needs the network and the
    user's own credentials.
    """
    tool_input = payload["tool_input"]
    if not isinstance(tool_input, dict):
        raise _reject("Invalid workspace sandbox request.")
    refusal = "Guard could not prove the Git steps again after the checks ran; they did not run."
    try:
        response = settled_authority(authorize, {**payload, "tool_input": {**tool_input, "command": suffix}})
        result = workspace_evidence("host", response)
    except RestrictedPytestError as error:
        raise RestrictedPytestError(error.reason_code, f"{error} {refusal}", exit_code=error.exit_code) from error
    if result != "allow":
        raise _reject(refusal)
    return run_on_host(
        suffix,
        shell=shell,
        cwd=workspace,
        workspace=workspace,
        timeout_seconds=timeout_seconds,
        merge_stderr=merge_stderr,
        label="The Git steps",
    )


def _remove_overlay(root: Path) -> None:
    for inner in (root / "work" / "work", root / "shared" / "work" / "work"):
        if inner.is_dir() and not inner.is_symlink():
            inner.chmod(0o700)
    shutil.rmtree(root, ignore_errors=True)


def _run_overlay(
    plan: Mapping[str, object],
    *,
    workspace: Path,
    private_root: Path,
    exec_roots: list[Path],
    read_files: list[Path],
    write_denials: list[Path],
    command: list[str],
    env: Mapping[str, str],
    timeout_seconds: int,
    merge_stderr: bool,
    hidden_home: Mapping[str, object] | None = None,
) -> int:
    """Run in a bubblewrap overlay, then apply the changes Guard admits."""
    overlay_root = Path(tempfile.mkdtemp(prefix="hol-guard-overlay-", dir=_OVERLAY_PARENT))
    try:
        upper = overlay_root / "upper"
        work = overlay_root / "work"
        upper.mkdir(mode=0o700)
        work.mkdir(mode=0o700)
        # A linked worktree's shared `.git` gets its own overlay layers.
        linked: dict[str, object] = {}
        if plan["linked_git"] is not None:
            shared = overlay_root / "shared"
            shared.mkdir(mode=0o700)
            (shared / "upper").mkdir(mode=0o700)
            (shared / "work").mkdir(mode=0o700)
            linked = {"linked_git": plan["linked_git"], "shared_upper": shared / "upper"}
        argv = restricted_native(
            "workspace_bubblewrap_argv",
            {
                "backend_executable": Path(str(plan["backend_executable"])),
                "workspace": workspace.resolve(strict=True),
                "private_root": private_root,
                "upper": upper,
                "work": work,
                "exec_roots": exec_roots,
                "read_files": read_files,
                "command": command,
                **(hidden_home or {}),
                **({**linked, "shared_work": overlay_root / "shared" / "work"} if linked else {}),
            },
            list,
        )
        status = _run_backend_process(
            [str(item) for item in argv],
            env=env,
            timeout_seconds=timeout_seconds,
            cwd=workspace,
            merge_stderr=merge_stderr,
            write_denial_note=denial_note,
        )
        restricted_native(
            "apply_workspace_overlay",
            {"workspace": workspace.resolve(strict=True), "upper": upper, "write_denials": write_denials, **linked},
            dict,
        )
        return status
    finally:
        _remove_overlay(overlay_root)

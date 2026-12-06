"""Run a step Guard proved again directly on the host, outside the sandbox."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
from pathlib import Path

from .restricted_pytest_model import RestrictedPytestError

# Variables that move Git to another repository, index or object store. A host
# step runs in the directory Guard judged, so Git must find its repository
# there.
_GIT_LOCATION = frozenset(
    {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_WORK_TREE",
    }
)


def run_on_host(
    command: str,
    *,
    cwd: Path,
    workspace: Path,
    timeout_seconds: int,
    merge_stderr: bool,
    label: str,
    excluded: tuple[Path, ...] = (),
) -> int:
    """Run `command` with `/bin/sh` in `cwd` and return its exit status.

    `label` names the step in the timeout error. The search path drops every
    entry inside `workspace` or `excluded`, which hold files the step's own
    repository or contained work could have written, and Git finds its
    repository from `cwd` alone.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    environment = {name: value for name, value in os.environ.items() if name not in _GIT_LOCATION}
    environment["PATH"] = outside_search_path(os.environ.get("PATH", ""), workspace, *excluded)
    process = subprocess.Popen(
        ["/bin/sh", "-c", command],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.STDOUT if merge_stderr else None,
        start_new_session=True,
    )
    try:
        return_code = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as error:
        with contextlib.suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise RestrictedPytestError(
            "pytest_restricted_timeout",
            f"{label} exceeded the {timeout_seconds}-second execution deadline.",
            exit_code=124,
        ) from error
    return return_code if return_code >= 0 else 128 + abs(return_code)


def run_git_on_host(
    arguments: list[str],
    *,
    cwd: Path,
    workspace: Path,
    timeout_seconds: int,
    excluded: tuple[Path, ...] = (),
    program: str = "git",
    stderr: str = "keep",
    capture: bool = False,
) -> int:
    """Run `<program> <arguments>` in `cwd` without a shell and return its exit status.

    `program` is `git` or a reader the hook planned as a host step. `stderr` is
    `keep`, `discard` (`2>/dev/null`) or `merge` (`2>&1`), as the step ended.
    With `capture`, the output goes to `sys.stdout` rather than the inherited
    descriptor, so the step's output filters can read it.

    The Windows workspace sandbox has no shell for its Git steps. `git` is found
    on a search path that drops every entry inside `workspace`, as `run_on_host`
    does, and starts with the arguments Guard already proved as given.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    environment = {name: value for name, value in os.environ.items() if name not in _GIT_LOCATION}
    search_path = outside_search_path(os.environ.get("PATH", ""), workspace, *excluded)
    environment["PATH"] = search_path
    git = _git_outside(search_path, program)
    if git is None:
        raise RestrictedPytestError(
            "pytest_restricted_sandbox_unavailable",
            f"{program} could not be found outside the workspace for the host steps.",
        )
    process = subprocess.Popen(
        # The arguments were proved by Guard as given, and no shell reads them.
        # nosemgrep: dangerous-subprocess-use-tainted-env-args
        [git, *arguments],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else None,
        stderr=_HOST_STDERR[stderr],
    )
    try:
        if capture:
            output, _ = process.communicate(timeout=timeout_seconds)
            sys.stdout.write(output.decode("utf-8", errors="replace"))
            sys.stdout.flush()
            return process.returncode
        return process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.wait()
        raise RestrictedPytestError(
            "pytest_restricted_timeout",
            f"The Git steps exceeded the {timeout_seconds}-second execution deadline.",
            exit_code=124,
        ) from error


# Where a host step's standard error goes: inherited, dropped, or into its
# standard output.
_HOST_STDERR: dict[str, int | None] = {"keep": None, "discard": subprocess.DEVNULL, "merge": subprocess.STDOUT}


def _git_outside(search_path: str, program: str = "git") -> str | None:
    """The first `program` (by default `git`) found inside one of the absolute `search_path` entries.

    `shutil.which` also looks in the current directory on Windows (Python 3.10
    does so even with an explicit path), where the run could have planted a
    `git.bat`. Each entry is searched on its own by joining the name onto the
    absolute entry, so a match can only sit directly in that entry.
    """
    extensions = [""]
    if os.name == "nt":
        extensions = [ext.lower() for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if ext]
    for entry in search_path.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        for extension in extensions:
            candidate = os.path.join(entry, program + extension)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def outside_search_path(search_path: str, workspace: Path, *excluded: Path) -> str:
    """`search_path` without relative entries or entries inside `workspace` or `excluded`.

    The checks could plant a `git` or `gh` in a relative or workspace entry,
    and a new checkout holds whatever its branch tracks; a host step would run
    either unsandboxed, as the sandbox's own PATH filter anticipates.
    """
    roots = [root.resolve() for root in (workspace, *excluded)]
    kept: list[str] = []
    for entry in search_path.split(os.pathsep):
        if not os.path.isabs(entry):
            continue
        resolved = Path(entry).resolve()
        if not any(resolved == root or resolved.is_relative_to(root) for root in roots):
            kept.append(entry)
    return os.pathsep.join(kept)

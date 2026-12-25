"""Windows execution of the workspace sandbox's command lists.

An AppContainer has no shell, so native authority reads the command list into
steps (see `guard-command`'s `windows_workspace`) and this module walks them:
`cd` moves the directory the next run starts in, `&&` and `;` decide whether a
step runs, and each run is one `workspace-contained-v1` launch of the snapshot
runner, which copies its changes back to the workspace when it ends. Output
filters and `2>&1` / `2>/dev/null` are applied to the captured stream here,
as the sink applies them for a peeled wrapper, and a run's `> file` is written
here too, in the workspace, once the run has ended. A `> /tmp/<name>.log` the
planner read as a scratch log is written in the profile's temporary folder
instead, after this module checks the folder is the one `TEMP` and `TMP` name.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import stat
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from ..native_restricted_pytest import restricted_native
from .contained_authority import settled_authority
from .contained_test_request import workspace_evidence
from .contained_wrapper import bounded_output, output_filter
from .host_steps import run_git_on_host
from .restricted_pytest_model import (
    _DEFAULT_TIMEOUT_SECONDS,
    PYTEST_READ_ONLY_PROFILE_VERSION,
    RestrictedPytestError,
)
from .restricted_pytest_sandbox import _run_backend_process
from .restricted_workspace import WORKSPACE_PROFILE, _reject
from .restricted_workspace import run_workspace_contained as _run_posix_workspace
from .restricted_workspace_windows_box import box_launch, switch_fields
from .restricted_workspace_windows_scratch import in_temporary_folder, report_only, report_status

# The runner stages a private copy of the root before the run's own deadline
# starts and publishes its changes after it ends; killing it on the run's
# deadline alone would land in the middle of the publish.
_STAGING_GRACE_SECONDS = 120
_MAX_STEPS = 8


def _expect_mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise _reject("Invalid workspace sandbox plan.")
    return value


# A run step is a workspace-contained launch, or a virtual environment's
# pytest run in the read-only pytest profile, which publishes nothing back.
_RUN_PROFILES = frozenset({WORKSPACE_PROFILE, PYTEST_READ_ONLY_PROFILE_VERSION})


def _run_argv(plan: Mapping[str, object], timeout_seconds: int) -> list[str]:
    command = plan.get("command")
    profile = plan.get("profile_version")
    if (
        profile not in _RUN_PROFILES
        or plan.get("backend") != "windows-appcontainer"
        or not isinstance(command, list)
        or not command
        or not all(isinstance(item, str) for item in command)
        or not 0 < timeout_seconds <= 86400
    ):
        raise _reject("Invalid workspace sandbox plan.")
    # A Python or pytest run's import path, which the runner checks names a
    # folder of its private copy.
    python_path = plan.get("python_path")
    if python_path is not None and not isinstance(python_path, str):
        raise _reject("Invalid workspace sandbox plan.")
    return [
        str(plan["backend_executable"]),
        "contained-readonly-windows",
        "--profile",
        str(profile),
        "--workspace",
        str(plan["workspace"]),
        "--cwd",
        str(plan["cwd"]),
        "--timeout-seconds",
        str(timeout_seconds),
        *(["--python-path", python_path] if python_path is not None else []),
        "--",
        *command,
    ]


def _redirect_entry(raw: object, *, root: Path, scratch: bool = False) -> Path:
    """The file a run's `> file` writes: a plain file, or a name not yet taken,
    inside the root and outside Git's own directory.

    A link, a directory, a device and a file with another hard link are
    refused: writing through them would reach past the root. A scratch log
    sits directly in the folder `TEMP` and `TMP` both name instead, which the
    planner proved is the profile's temporary folder; it is held to the same
    refusals.
    """
    if not isinstance(raw, str) or not raw:
        raise _reject("Invalid workspace sandbox plan.")
    named = Path(raw)
    parent = named.parent.resolve()
    entry = parent / named.name
    if scratch:
        if not in_temporary_folder(named, parent) or _is_link(entry) is not False:
            raise _reject("Invalid workspace sandbox plan.")
    else:
        base = root.resolve()
        if (
            not named.name
            or not parent.is_relative_to(base)
            or entry == base
            or any(_git_name(part) for part in entry.relative_to(base).parts)
            or _is_link(entry) is not False
        ):
            raise _reject("Invalid workspace sandbox plan.")
    if entry.exists():
        details = entry.stat()
        if not stat.S_ISREG(details.st_mode) or details.st_nlink > 1:
            raise _reject("Invalid workspace sandbox plan.")
    return entry


def _run_step(step: Mapping[str, object], *, root: Path, timeout_seconds: int) -> int:
    plan = _expect_mapping(step.get("plan"))
    # A `timeout N` the planner read in front of a Python run bounds that run.
    bound = plan.get("timeout_seconds")
    if bound is not None:
        if not isinstance(bound, int) or isinstance(bound, bool) or bound <= 0:
            raise _reject("Invalid workspace sandbox plan.")
        timeout_seconds = min(timeout_seconds, bound)
    argv = _run_argv(plan, timeout_seconds)
    # Settings the command put in front of a Python run; the planner admits
    # only presentation and locale names, which the runner passes through.
    settings: dict[str, str] = {}
    for name, value in _expect_mapping(plan.get("environment", {})).items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise _reject("Invalid workspace sandbox plan.")
        settings[name] = value
    filtered = output_filter(step.get("output"))
    stderr = step.get("stderr")
    if stderr not in {"keep", "merge", "discard"}:
        raise _reject("Invalid workspace sandbox plan.")
    merge = stderr == "merge" or (filtered is not None and filtered.merge_stderr)
    quiet = contextlib.redirect_stderr(io.StringIO()) if stderr == "discard" else contextlib.nullcontext()
    # `> file`: the shell opens the file before the program starts and the
    # program's output lands in it. The copy never holds the file, so the
    # sink opens it here, keeps the output's own bytes (after a `2>&1`, both
    # streams) and writes them once the run's changes are copied back.
    redirect = step.get("redirect")
    scratch = step.get("scratch_log", False)
    if not isinstance(scratch, bool) or (scratch and redirect is None):
        raise _reject("Invalid workspace sandbox plan.")
    entry: Path | None = None
    taken: bytearray | None = None
    cut: list[bool] = []
    if redirect is not None:
        # The one output handling a redirect carries is a trailing report,
        # which the sink prints after the file is written.
        if filtered is not None and not report_only(filtered):
            raise _reject("Invalid workspace sandbox plan.")
        entry = _redirect_entry(redirect, root=root, scratch=scratch)
        try:
            entry.write_bytes(b"")
        except OSError as error:
            sys.stderr.write(f"bash: {entry.name}: {error.strerror or 'cannot create'}\n")
            sys.stderr.flush()
            # The shell runs no program, and a report still prints its arm.
            return 1 if filtered is None else report_status(filtered, 1)
        taken = bytearray()
    try:
        with bounded_output(filtered), quiet:
            exit_code = _run_backend_process(
                argv,
                env={**os.environ, **settings},
                timeout_seconds=timeout_seconds + _STAGING_GRACE_SECONDS,
                cwd=Path(str(plan["cwd"])),
                merge_stderr=merge,
                stdout_capture=taken,
                stdout_cut=lambda: cut.append(True),
            )
    finally:
        saved = taken is None or _write_redirect(redirect, bytes(taken), root=root, scratch=scratch)
    if cut and entry is not None:
        saved = False
        sys.stderr.write(f"[HOL Guard] {entry.name} holds only the start of this output, which was too long to keep.\n")
        sys.stderr.flush()
    if not saved and exit_code == 0:
        # The program would have met the failed write itself.
        exit_code = 1
    if filtered is None:
        return exit_code
    if redirect is not None:
        return report_status(filtered, exit_code)
    return filtered.ended(exit_code)


def _write_redirect(redirect: object, output: bytes, *, root: Path, scratch: bool = False) -> bool:
    """Put a run's captured output in the file its `> file` named, which is
    judged again because the run's changes were copied back since. Whether all
    of it landed there."""
    try:
        _redirect_entry(redirect, root=root, scratch=scratch).write_bytes(output)
    except (OSError, RestrictedPytestError) as error:
        # The program put a folder or a link in the file's place meanwhile, or
        # the disk refused the write.
        reason = getattr(error, "strerror", None) or "cannot write"
        sys.stderr.write(f"bash: {Path(str(redirect)).name}: {reason}\n")
        sys.stderr.flush()
        return False
    return True


def _host_step(
    step: Mapping[str, object],
    payload: dict[str, object],
    *,
    root: Path,
    workspace: Path,
    authorize: Callable[[dict[str, object]], object],
    timeout_seconds: int,
) -> int:
    """Run one Git step outside the sandbox once Guard proves it on its own.

    The step is judged as the command it was planned as, with the directory it
    runs in, so a repository the earlier steps changed is judged as it is now.
    """
    arguments = step.get("arguments")
    text = step.get("text")
    program = step.get("program", "git")
    stderr = step.get("stderr", "keep")
    cwd = Path(str(step.get("cwd")))
    tool_input = payload.get("tool_input")
    if (
        stderr not in {"keep", "merge", "discard"}
        or not isinstance(arguments, list)
        or not arguments
        or not all(isinstance(item, str) for item in arguments)
        or not isinstance(tool_input, dict)
        or not isinstance(text, str)
        or not isinstance(program, str)
        or program not in _HOST_PROGRAMS
        or not text.endswith(_host_text(program, arguments))
        or not cwd.resolve().is_relative_to(root.resolve())
    ):
        raise _reject("Invalid workspace sandbox plan.")
    response = settled_authority(authorize, {**payload, "tool_input": {**tool_input, "command": text}})
    if workspace_evidence("windows_reader", response) != "allow":
        raise _reject("Guard could not prove the host step on its own; it did not run.")
    # `git status | tail -4`: the filters read the step's output, as a run's.
    filtered = output_filter(step.get("output"))
    if filtered is not None and filtered.merge_stderr and stderr != "merge":
        raise _reject("Invalid workspace sandbox plan.")
    with bounded_output(filtered):
        status = run_git_on_host(
            arguments,
            cwd=cwd,
            workspace=workspace,
            timeout_seconds=timeout_seconds,
            excluded=(root,),
            program=program,
            stderr=str(stderr),
            capture=filtered is not None,
        )
    return status if filtered is None else filtered.ended(status)


# The readers the planner may hand over as host steps, beside Git.
_HOST_PROGRAMS = frozenset({"git", "cat", "grep", "head", "ls", "printf", "rg", "sed", "tail", "wc"})
_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=@%+,-")


def _host_text(program: str, arguments: list[str]) -> str:
    """The end of the text Guard judged for a host step: Git words as given,
    a reader's words single-quoted unless plain, as the planner writes them."""
    if program == "git":
        return " && git " + " ".join(arguments)
    words = [word if word and set(word) <= _PLAIN else "'" + word.replace("'", "'\\''") + "'" for word in arguments]
    return f" && {program} " + " ".join(words)


def _list_step(step: Mapping[str, object], *, root: Path) -> int:
    """List a directory inside the root the way `ls` prints to a pipe."""
    directory = Path(str(step["directory"])).resolve()
    if not directory.is_relative_to(root.resolve()):
        raise _reject("Invalid workspace sandbox plan.")
    # A directory removed or unreadable since planning fails this step the
    # way `ls` does, and the list goes on as the shell would.
    try:
        names = sorted(entry.name for entry in directory.iterdir() if not entry.name.startswith("."))
    except OSError as error:
        sys.stderr.write(f"ls: cannot access '{directory}': {error.strerror or 'unreadable'}\n")
        sys.stderr.flush()
        return 2
    sys.stdout.write("".join(f"{name}\n" for name in names))
    sys.stdout.flush()
    return 0


def _read_step(step: Mapping[str, object], *, root: Path) -> int:
    """Answer a reader list (`grep`, `rg`, `find`, `sed -n`, ...) inside Guard.

    The native runtime reads the workspace in place: it stays inside the root,
    follows no link, refuses hard-linked files and treats Git metadata and
    credential files as absent, then returns what the tools would print.
    """
    stages = step.get("stages")
    cwd = Path(str(step.get("cwd"))).resolve()
    if (
        not isinstance(stages, list)
        or not stages
        or not all(isinstance(stage, list) and all(isinstance(word, str) for word in stage) for stage in stages)
        or not cwd.is_relative_to(root.resolve())
    ):
        raise _reject("Invalid workspace sandbox plan.")
    answer = restricted_native(
        "read_workspace",
        {"stages": stages, "cwd": cwd, "root": root.resolve()},
        dict,
    )
    stdout, errors, status = answer.get("stdout"), answer.get("stderr"), answer.get("status")
    if not isinstance(stdout, str) or not isinstance(errors, str) or not isinstance(status, int):
        raise _reject("Invalid workspace sandbox plan.")
    filtered = output_filter(step.get("output"))
    stderr = step.get("stderr")
    if stderr not in {"keep", "merge", "discard"}:
        raise _reject("Invalid workspace sandbox plan.")
    merge = stderr == "merge" or (filtered is not None and filtered.merge_stderr)
    with bounded_output(filtered):
        sys.stdout.write(stdout)
        if errors and stderr != "discard":
            (sys.stdout if merge else sys.stderr).write(errors)
        sys.stdout.flush()
        sys.stderr.flush()
    return status if filtered is None else filtered.ended(status)


def _is_link(entry: Path) -> bool | None:
    """Whether `entry` is a link or reparse point; `None` when unreadable."""
    try:
        details = entry.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return None
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(details.st_mode) or bool(getattr(details, "st_file_attributes", 0) & reparse)


def _git_name(name: str) -> bool:
    """Windows drops trailing dots and spaces and compares without case."""
    return name.rstrip(". ").lower() == ".git"


def _plain_tree(directory: Path) -> bool:
    """A tree with no Git directory and no link or reparse point inside."""
    for current, names, files in os.walk(directory, followlinks=False, onerror=_raise):
        for name in [*names, *files]:
            if _git_name(name) or _is_link(Path(current) / name) is not False:
                return False
    return True


def _raise(error: OSError) -> None:
    raise error


def _writable(path: str) -> None:
    """Clear the read-only attribute, which Windows keeps from removing a file.

    Windows keeps one attribute for every name of a file, so clearing it on an
    entry with another hard link would make that other name writable too. Such
    an entry keeps its attribute and its removal fails as `rm` would.
    """
    status = os.lstat(path)
    if not stat.S_ISDIR(status.st_mode) and status.st_nlink > 1:
        raise PermissionError(f"cannot remove {path}: the file has other hard links")
    os.chmod(path, status.st_mode | stat.S_IWRITE)


def _retry_read_only(function: Callable[..., object], path: str, _error: object) -> None:
    """Retry a file or folder removal that a read-only attribute refused."""
    if function not in (os.unlink, os.rmdir, os.remove):
        raise OSError(f"cannot remove {path}")
    _writable(path)
    function(path)


def _remove_tree(directory: Path) -> None:
    if sys.version_info >= (3, 12):
        shutil.rmtree(directory, onexc=_retry_read_only)
    else:
        shutil.rmtree(directory, onerror=_retry_read_only)


def _remove_step(step: Mapping[str, object], *, root: Path) -> int:
    """Remove entries inside the root the way `rm [-r] [-f]` does."""
    paths = step.get("paths")
    recursive, force = step.get("recursive"), step.get("force")
    if not isinstance(paths, list) or not paths or not isinstance(recursive, bool) or not isinstance(force, bool):
        raise _reject("Invalid workspace sandbox plan.")
    base = root.resolve()
    status = 0
    for raw in paths:
        named = Path(str(raw))
        # The planner read each entry; one that has since moved outside the
        # root, become the root itself or turned into a link is refused
        # rather than followed.
        parent = named.parent.resolve()
        entry = parent / named.name
        if not named.name or not parent.is_relative_to(base) or entry == base:
            raise _reject("Invalid workspace sandbox plan.")
        if any(_git_name(part) for part in entry.relative_to(base).parts):
            raise _reject("Invalid workspace sandbox plan.")
        linked = _is_link(entry)
        if linked is None:
            sys.stderr.write(f"rm: cannot remove '{entry}': Permission denied\n")
            status = 1
            continue
        if linked:
            raise _reject("Invalid workspace sandbox plan.")
        try:
            if entry.is_dir():
                if not recursive:
                    sys.stderr.write(f"rm: cannot remove '{entry}': Is a directory\n")
                    status = 1
                    continue
                # A nested repository or a link inside the tree was not
                # there when the planner read it; it is never taken.
                if not _plain_tree(entry):
                    raise _reject("Invalid workspace sandbox plan.")
                _remove_tree(entry)
            else:
                # POSIX `rm` removes a write-protected file when it does not
                # ask; Windows refuses one with the read-only attribute.
                if not os.access(entry, os.W_OK):
                    _writable(str(entry))
                entry.unlink()
        except FileNotFoundError:
            if not force:
                sys.stderr.write(f"rm: cannot remove '{entry}': No such file or directory\n")
                status = 1
        except OSError as error:
            sys.stderr.write(f"rm: cannot remove '{entry}': {error.strerror or 'failed'}\n")
            status = 1
    sys.stderr.flush()
    return status


# How `restricted_native` reports a request the runtime never answered, as
# opposed to a refusal the runtime gave.
_NO_ANSWER = "Native restricted execution preparation is unavailable ("


def _prepare(
    fields: dict[str, object], refusals: list[RestrictedPytestError] | None = None
) -> dict[str, object] | None:
    """The command list native authority reads, or `None` when it refuses one.
    `refusals` receives what it said, for a caller with no other route.

    A runtime that did not answer in time says nothing about the command, so
    ask once more and then stop, rather than hand the command to routes built
    for other receipts."""
    for attempt in range(2):
        try:
            return restricted_native("prepare_workspace_contained", fields, dict)
        except RestrictedPytestError as error:
            if not str(error).startswith(_NO_ANSWER):
                if fields.get("boxed"):
                    # It entered unproven, so no other route may run it.
                    raise
                if refusals is not None:
                    refusals.append(error)
                return None
            if attempt:
                raise _reject(
                    "Guard's runtime did not answer in time, so the command was not started. Try it again."
                ) from error
    return None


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
    """Run a command that holds a workspace receipt in this platform's sandbox.

    Windows has one runner for it. A command that runner does not take ends
    here: the macOS and Linux plan never describes a Windows run."""
    if sys.platform != "win32":
        return _run_posix_workspace(
            payload,
            workspace=workspace,
            cwd=cwd,
            authorize=authorize,
            first_receipt=first_receipt,
            home_dir=home_dir,
            timeout_seconds=timeout_seconds,
            merge_stderr=merge_stderr,
        )
    status = None
    refusals: list[RestrictedPytestError] = []
    if not merge_stderr and cwd.resolve(strict=True) == workspace.resolve(strict=True):
        status = run_windows_chain(
            payload,
            workspace=workspace,
            authorize=authorize,
            first_receipt=first_receipt,
            home_dir=home_dir,
            timeout_seconds=timeout_seconds,
            refusals=refusals,
        )
    if status is None:
        message = "Guard could not prepare this command for the Windows sandbox, so it was not started."
        if refusals:
            raise RestrictedPytestError(refusals[-1].reason_code, f"{message} {refusals[-1]}") from refusals[-1]
        raise _reject(message)
    return status


def run_windows_chain(
    payload: dict[str, object],
    *,
    workspace: Path,
    authorize: Callable[[dict[str, object]], object],
    first_receipt: Mapping[str, object],
    home_dir: Path | None,
    timeout_seconds: int,
    refusals: list[RestrictedPytestError] | None = None,
) -> int | None:
    """Run the command list the workspace receipt names, or `None` when native
    authority reads no list there and the caller's other routes apply. What it
    said about the command then is added to `refusals`."""
    first_receipt = dict(first_receipt)
    chain = workspace_evidence("chain", first_receipt) if sys.platform == "win32" else None
    if chain not in ("sandbox", "boxed"):
        return None
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        return None
    fields: dict[str, object] = {
        "text": tool_input["command"],
        "workspace": workspace,
        "home": home_dir or Path.home(),
        **switch_fields(timeout_seconds),
        **({"boxed": True} if chain == "boxed" else {}),
    }
    planned = _prepare(fields, refusals)
    if planned is None:
        return None
    steps = planned.get("steps")
    if not isinstance(steps, list) or not 0 < len(steps) <= _MAX_STEPS:
        raise _reject("Invalid workspace sandbox plan.")
    # A second receipt taken after planning must still bind the same evidence.
    second = settled_authority(authorize, payload)
    result = workspace_evidence("recheck", second, first=first_receipt)
    if result == "reject":
        raise _reject("Guard could not re-authorize this workspace sandbox execution.")
    if result != "same":
        raise _reject("The command evidence changed before launch.")
    if "box" in planned:
        # One copy for the whole list; nothing here runs the steps on the live tree instead.
        argv, bound = box_launch(planned["box"])
        return _run_backend_process(argv, env=dict(os.environ), timeout_seconds=bound, cwd=workspace)
    if chain == "boxed":
        raise _reject("Invalid workspace sandbox plan.")
    current = Path(str(planned["root"]))
    status = 0
    # The status a `NAME=$?` step kept, for the `exit $NAME` that ends the list.
    saved: int | None = None
    for raw in steps:
        step = _expect_mapping(raw)
        link = step.get("link")
        if link not in {"first", "and", "then"}:
            raise _reject("Invalid workspace sandbox plan.")
        # `a && b` leaves `b` out after a failure and keeps that status for
        # whatever follows, as the shell does; `;` always runs.
        if link == "and" and status != 0:
            continue
        kind = step.get("kind")
        if kind == "enter":
            current = Path(str(step["directory"]))
            if _is_link(current) is not False or not current.is_dir():
                # An earlier run took the folder away. Every later step was
                # planned for a shell standing in it, so the list ends here.
                sys.stderr.write(f"bash: cd: {current.name}: No such file or directory\n")
                sys.stderr.flush()
                return 1
            if step.get("announce"):
                sys.stdout.write(f"{current.as_posix()}\n")
                sys.stdout.flush()
            status = 0
        elif kind == "print":
            sys.stdout.write(str(step["text"]))
            sys.stdout.flush()
            status = 0
        elif kind == "fail":
            # A step the planner read as the failure its program reports
            # without starting it (`npm run` with no manifest to read).
            status = step.get("status")
            if not isinstance(status, int) or isinstance(status, bool) or not 0 < status < 256:
                raise _reject("Invalid workspace sandbox plan.")
            sys.stderr.write(str(step["text"]))
            sys.stderr.flush()
        elif kind == "list":
            status = _list_step(step, root=Path(str(planned["root"])))
        elif kind == "remove":
            status = _remove_step(step, root=Path(str(planned["root"])))
        elif kind == "run":
            status = _run_step(step, root=Path(str(planned["root"])), timeout_seconds=timeout_seconds)
        elif kind == "read":
            status = _read_step(step, root=Path(str(planned["root"])))
        elif kind == "save":
            # `NAME=$?` keeps the status before it; the assignment itself
            # succeeds, as the shell's does.
            saved = status
            status = 0
        elif kind == "exit":
            # `exit $NAME` ends the list with the kept status. The planner puts
            # it last, after the one save; anything else is not its plan.
            if saved is None:
                raise _reject("Invalid workspace sandbox plan.")
            return saved
        elif kind == "host":
            status = _host_step(
                step,
                payload,
                root=Path(str(planned["root"])),
                workspace=workspace,
                authorize=authorize,
                timeout_seconds=timeout_seconds,
            )
        else:
            raise _reject("Invalid workspace sandbox plan.")
    return status

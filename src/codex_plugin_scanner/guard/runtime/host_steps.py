"""Run a step Guard proved again directly on the host, outside the sandbox."""

from __future__ import annotations

import codecs
import contextlib
import os
import queue
import signal
import subprocess
import sys
import threading
import time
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


def _changes_the_shell(name: str) -> bool:
    """Whether bash takes `name` from the environment as a function or as options.

    An exported function named `git` would stand in for the Git that Guard judged.
    """
    return sys.platform == "linux" and (name.startswith("BASH_FUNC_") or name in {"SHELLOPTS", "BASHOPTS"})


def run_on_host(
    command: str,
    *,
    shell: list[str],
    cwd: Path,
    workspace: Path,
    timeout_seconds: int,
    merge_stderr: bool,
    label: str,
    excluded: tuple[Path, ...] = (),
) -> int:
    """Run `command` with `shell`, the sandbox's own, in `cwd` and return its exit status.

    `label` names the step in the timeout error. The search path drops every
    entry inside `workspace` or `excluded`, which hold files the step's own
    repository or contained work could have written, and Git finds its
    repository from `cwd` alone.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    environment = {
        name: value for name, value in os.environ.items() if name not in _GIT_LOCATION and not _changes_the_shell(name)
    }
    environment["PATH"] = outside_search_path(os.environ.get("PATH", ""), workspace, *excluded)
    process = subprocess.Popen(
        [*shell, command],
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
            return _relay_output(process, time.monotonic() + timeout_seconds)
        return process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.wait()
        raise RestrictedPytestError(
            "pytest_restricted_timeout",
            f"The Git steps exceeded the {timeout_seconds}-second execution deadline.",
            exit_code=124,
        ) from error


def _relay_output(process: subprocess.Popen[bytes], deadline: float) -> int:
    """Copy a host step's output to `sys.stdout` as it arrives, then wait for it.

    Each chunk is decoded with `surrogateescape`, as the output filters read a
    contained run's output, so a byte that is not UTF-8 reaches them, and the
    stream after them, as itself. Whatever arrived before the deadline stays
    written when the step times out, so the filters still show it.
    """
    chunks: queue.Queue[bytes] = queue.Queue()
    stream = process.stdout
    if stream is None:
        return process.wait(timeout=max(deadline - time.monotonic(), 0))

    descriptor = stream.fileno()

    def pump() -> None:
        try:
            while chunk := os.read(descriptor, _RELAY_CHUNK):
                chunks.put(chunk)
        finally:
            chunks.put(b"")

    threading.Thread(target=pump, daemon=True).start()
    decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _drain(chunks, decoder)
                raise subprocess.TimeoutExpired(process.args, 0)
            try:
                chunk = chunks.get(timeout=remaining)
            except queue.Empty:
                _drain(chunks, decoder)
                raise subprocess.TimeoutExpired(process.args, 0) from None
            if not chunk:
                break
            sys.stdout.write(decoder.decode(chunk))
    finally:
        sys.stdout.write(decoder.decode(b"", final=True))
        sys.stdout.flush()
    return process.wait(timeout=max(deadline - time.monotonic(), 0.001))


def _drain(chunks: queue.Queue[bytes], decoder: codecs.IncrementalDecoder) -> None:
    """Write what the step printed before its deadline and was still queued.

    The pump may have read a chunk the relay had not written yet; it gets a
    short grace to hand that over, and stops early at the end of the output.
    """
    end = time.monotonic() + _DRAIN_GRACE_SECONDS
    while (remaining := end - time.monotonic()) > 0:
        try:
            chunk = chunks.get(timeout=remaining)
        except queue.Empty:
            return
        if not chunk:
            return
        sys.stdout.write(decoder.decode(chunk))


_RELAY_CHUNK = 64 * 1024
_DRAIN_GRACE_SECONDS = 0.5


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

"""Fail-closed launcher for repository-controlled pytest execution.

Pytest imports tests, conftest.py files, configured plugins, and application
modules during collection. This module treats pytest as repository-code
execution and intentionally has no unsandboxed fallback.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path

from ..native_restricted_pytest import decode_native_plan, restricted_native
from .restricted_pytest_model import (
    _DEFAULT_TIMEOUT_SECONDS,
    PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE,
    PYTEST_INVALID_COMMAND_REASON_CODE,
    PYTEST_INVALID_WORKSPACE_REASON_CODE,
    PYTEST_READ_ONLY_PROFILE_VERSION,
    PYTEST_RESTRICTED_PROFILE_VERSION,
    PYTEST_RESTRICTED_REASON_CODE,
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
    RestrictedPytestError,
    RestrictedPytestPlan,
)
from .restricted_pytest_sandbox import (
    _backend_argv as _build_backend_argv,
)
from .restricted_pytest_sandbox import (
    _link_user_site,
    _restricted_environment,
    _run_backend_process,
)
from .restricted_pytest_sandbox import (
    _macos_profile as _build_macos_profile,
)
from .restricted_workspace_git_links import GitDataWatch, watched_git_data
from .restricted_workspace_grant_lookup import contained_guard_home

# Copying the workspace and the virtual environment into the snapshot happens
# before the contained deadline starts, so the outer wait allows for it.
_WINDOWS_STAGING_GRACE_SECONDS = 120

# One output line that names a Git folder and says a write to it was refused.
_GIT_WRITE_REFUSED = re.compile(
    rb"(?=.*\.git(?![\w-]))(?=.*(?:Operation not permitted|Read-only file system))", re.IGNORECASE
)
_GIT_WRITE_NOTE = (
    "A test tried to change this workspace's Git data. HOL Guard keeps hooks, settings and, on Linux, all of "
    "Git's data in the workspace unchanged while tests run, because Git would later run them outside the sandbox. "
    "Create the repository in pytest's tmp_path instead; that folder is not restricted."
)


def prepare_restricted_pytest(
    command: Sequence[str],
    *,
    workspace: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    platform: str | None = None,
    backend_executable: Path | None = None,
    read_only_workspace: bool = False,
) -> RestrictedPytestPlan:
    """Present the native validated launch plan without recalculating authority."""
    result = restricted_native(
        "prepare",
        {
            "command": [str(item) for item in command],
            "workspace": workspace,
            "cwd": cwd or Path.cwd(),
            "home": home_dir,
            "platform": platform or sys.platform,
            "backend_executable": backend_executable,
            "read_only_workspace": read_only_workspace,
        },
        dict,
    )
    profile = PYTEST_READ_ONLY_PROFILE_VERSION if read_only_workspace else PYTEST_RESTRICTED_PROFILE_VERSION
    return decode_native_plan(result, (profile,))


def run_restricted_pytest(
    command: Sequence[str],
    *,
    workspace: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout_seconds: int = _DEFAULT_TIMEOUT_SECONDS,
    platform: str | None = None,
    backend_executable: Path | None = None,
    read_only_workspace: bool = False,
    merge_stderr: bool = False,
) -> int:
    """Run pytest inside the default restricted profile, with no fallback."""

    if timeout_seconds <= 0 or timeout_seconds > 24 * 60 * 60:
        raise RestrictedPytestError(
            PYTEST_INVALID_COMMAND_REASON_CODE,
            "Restricted pytest timeout must be between 1 second and 24 hours.",
        )
    plan = prepare_restricted_pytest(
        command,
        workspace=workspace,
        cwd=cwd,
        home_dir=home_dir,
        platform=platform,
        backend_executable=backend_executable,
        read_only_workspace=read_only_workspace,
    )
    if plan.backend == "windows-appcontainer":
        return _run_windows_pytest(plan, timeout_seconds=timeout_seconds, merge_stderr=merge_stderr)
    with tempfile.TemporaryDirectory(prefix="hol-guard-pytest-") as temporary_directory:
        private_root = Path(temporary_directory).resolve()
        private_home = private_root / "home"
        private_tmp = private_root / "tmp"
        private_home.mkdir(mode=0o700)
        private_tmp.mkdir(mode=0o700)
        source = env if env is not None else os.environ
        user_site_root = _link_user_site(source, private_home)
        launch_env = _restricted_environment(
            source,
            workspace=plan.workspace,
            cwd=plan.cwd,
            private_home=private_home,
            private_tmp=private_tmp,
            allowed_executables=plan.allowed_executables,
            user_site_root=user_site_root,
        )
        if read_only_workspace:
            # Normal pytest caches belong to this run, not the protected source tree.
            launch_env["PYTHONDONTWRITEBYTECODE"] = "1"
            launch_env["PYTEST_ADDOPTS"] = f"-o cache_dir={shlex.quote(str(private_tmp / 'pytest-cache'))}"
        with _git_data_checked(plan, read_only_workspace=read_only_workspace) as marks:
            box_marks = dict(marks)
            if box_marks:
                # The marks lie in `<guard home>/contained-runs/`.
                box_marks["guard_home"] = Path(str(box_marks["box_marker"])).parents[1]
            return _run_backend_process(
                _backend_argv(plan, private_root=private_root, user_site_root=user_site_root, box_marks=box_marks),
                env=launch_env,
                timeout_seconds=timeout_seconds,
                cwd=plan.cwd,
                merge_stderr=merge_stderr,
                write_denial_note=None if read_only_workspace else _git_write_note,
            )


def _git_data_checked(
    plan: RestrictedPytestPlan, *, read_only_workspace: bool
) -> AbstractContextManager[dict[str, object]]:
    """Check what a run that may write the workspace left there for Git."""
    if read_only_workspace:
        return nullcontext({})
    from ..config import resolve_guard_home

    # The home the active store answers from is where Guard later settles the record.
    home = contained_guard_home() or resolve_guard_home()
    return watched_git_data(
        GitDataWatch(),
        {"linked_git": None},
        workspace=plan.workspace,
        guard_home=home if home.is_dir() else None,
        new_repositories=True,
    )


def _git_write_note(outputs: Iterable[bytes]) -> str | None:
    """Say why a write to Git's data failed, when the output shows one did."""
    refused = any(_GIT_WRITE_REFUSED.match(line) for output in outputs for line in bytes(output).splitlines())
    return _GIT_WRITE_NOTE if refused else None


def _run_windows_pytest(plan: RestrictedPytestPlan, *, timeout_seconds: int, merge_stderr: bool) -> int:
    """Run the plan inside the native LPAC snapshot runner.

    The runner owns the whole containment on Windows: it copies the workspace
    and the virtual environment into a credential-filtered read-only snapshot,
    gives the run a private HOME and TEMP, withholds the network capability,
    and discards the snapshot whole. Nothing is published back, so a read-only
    pytest run leaves the live workspace untouched.
    """
    if (
        sys.platform != "win32"
        or plan.profile_version != PYTEST_READ_ONLY_PROFILE_VERSION
        or not 0 < timeout_seconds <= 86400
    ):
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Unexpected contained pytest plan.")
    argv = [
        str(plan.backend_executable),
        "contained-readonly-windows",
        "--profile",
        plan.profile_version,
        "--workspace",
        str(plan.workspace),
        "--cwd",
        str(plan.cwd),
        "--timeout-seconds",
        str(timeout_seconds),
        "--",
        *plan.command,
    ]
    return _run_backend_process(
        argv,
        env=os.environ,
        timeout_seconds=timeout_seconds + _WINDOWS_STAGING_GRACE_SECONDS,
        cwd=plan.cwd,
        merge_stderr=merge_stderr,
    )


def _backend_argv(
    plan: RestrictedPytestPlan,
    *,
    private_root: Path,
    user_site_root: Path | None = None,
    box_marks: Mapping[str, object] | None = None,
) -> list[str]:
    """Compatibility wrapper for focused profile tests."""

    return _build_backend_argv(plan, private_root=private_root, user_site_root=user_site_root, box_marks=box_marks)


def _macos_profile(plan: RestrictedPytestPlan, *, private_root: Path) -> str:
    """Compatibility wrapper for focused profile tests."""

    return _build_macos_profile(plan, private_root=private_root)


__all__ = [
    "PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE",
    "PYTEST_INVALID_COMMAND_REASON_CODE",
    "PYTEST_INVALID_WORKSPACE_REASON_CODE",
    "PYTEST_RESTRICTED_PROFILE_VERSION",
    "PYTEST_RESTRICTED_REASON_CODE",
    "PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE",
    "RestrictedPytestError",
    "RestrictedPytestPlan",
    "prepare_restricted_pytest",
    "run_restricted_pytest",
]

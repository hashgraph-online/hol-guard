"""Direct Node test execution under the shared read-only OS capability boundary."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from ..native_restricted_pytest import native_launch_plan, restricted_native
from .restricted_pytest_model import NODE_TEST_READ_ONLY_PROFILE_VERSION, RestrictedPytestError, RestrictedPytestPlan
from .restricted_pytest_sandbox import _backend_argv, _restricted_environment, _run_backend_process

_INVALID = "node_test_restricted_invalid_command"
_MAGIC = {b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"}


def _node_runtime_args(command: Sequence[str]) -> tuple[str, ...]:
    return tuple(restricted_native("node_runtime_args", {"command": list(command)}, list))


def nearest_project_root(cwd: Path, workspace: Path, relative: str) -> Path:
    return Path(restricted_native("nearest_project_root", {"cwd": cwd, "workspace": workspace, "value": relative}, str))


def prepare_restricted_node_test(
    command: Sequence[str],
    *,
    workspace: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    platform: str | None = None,
    backend_executable: Path | None = None,
) -> RestrictedPytestPlan:
    return native_launch_plan(
        "prepare_node",
        command,
        workspace=workspace,
        cwd=cwd or workspace,
        home_dir=home_dir,
        platform=platform or sys.platform,
        backend_executable=backend_executable,
        profile=NODE_TEST_READ_ONLY_PROFILE_VERSION,
    )


def run_restricted_node_test(
    command: Sequence[str],
    *,
    workspace: Path,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout_seconds: int = 1800,
    prepared_plan: RestrictedPytestPlan | None = None,
    authorize_capability: Callable[[tuple[str, ...]], None] | None = None,
    merge_stderr: bool = False,
) -> int:
    if timeout_seconds <= 0 or timeout_seconds > 86400:
        raise RestrictedPytestError(_INVALID, "Protected Node timeout must be between 1 second and 24 hours.")
    plan = prepared_plan or prepare_restricted_node_test(command, workspace=workspace, cwd=cwd)
    if plan.profile_version == NODE_TEST_READ_ONLY_PROFILE_VERSION and plan.backend == "windows-appcontainer":
        # The native runner stages a private copy and publishes nothing back.
        from .restricted_node_tool import _run_windows_node_tool

        return _run_windows_node_tool(plan, timeout_seconds=timeout_seconds, merge_stderr=merge_stderr)
    if plan.profile_version != NODE_TEST_READ_ONLY_PROFILE_VERSION or plan.backend not in {
        "macos-seatbelt",
        "linux-bubblewrap",
    }:
        raise RestrictedPytestError(_INVALID, "Unexpected protected Node execution profile.")
    with tempfile.TemporaryDirectory(prefix="hol-guard-node-test-") as temporary:
        root = Path(temporary).resolve()
        home, tmp = root / "home", root / "tmp"
        home.mkdir(mode=0o700)
        tmp.mkdir(mode=0o700)
        launch_env = _restricted_environment(
            env if env is not None else os.environ,
            workspace=plan.workspace,
            cwd=plan.cwd,
            private_home=home,
            private_tmp=tmp,
            allowed_executables=plan.allowed_executables,
        )
        # Node preloads and search paths from the host are not repository test input.
        launch_env.pop("NODE_OPTIONS", None)
        launch_env.pop("NODE_PATH", None)
        from .restricted_node_capabilities import linux_node_environment

        launch_env = linux_node_environment(
            plan,
            private_root=root,
            environment=launch_env,
            timeout_seconds=timeout_seconds,
            authorize_capability=authorize_capability,
        )
        return _run_backend_process(
            _backend_argv(plan, private_root=root),
            env=launch_env,
            timeout_seconds=timeout_seconds,
            cwd=plan.cwd,
            node_virtual_address_space=plan.backend == "linux-bubblewrap",
            merge_stderr=merge_stderr,
        )

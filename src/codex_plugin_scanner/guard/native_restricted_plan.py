"""Decode the shared restricted runner plan."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .runtime.restricted_pytest_model import PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, RestrictedPytestError


def decode_native_plan(result: dict[str, Any], profiles: tuple[str, ...]):
    """Decode one profile-bound native DTO for every contained runner."""
    from .runtime.restricted_pytest_model import READ_ONLY_ROOT_PROFILES, RestrictedPytestPlan

    scalars = {"profile_version", "backend", "backend_executable", "workspace", "cwd", "executable"}
    arrays = {"command", "allowed_executables", "denied_capabilities"}
    # Only a plan that runs Git grants read-only roots: its linked worktree
    # metadata. A Git plan always names them; an inline program only when it
    # runs Git from a linked worktree.
    profile_version = result.get("profile_version")
    if profile_version == "git-readonly-v1" or (
        profile_version in READ_ONLY_ROOT_PROFILES and "read_only_roots" in result
    ):
        arrays.add("read_only_roots")
    # Only a native build plan names the directories it may write.
    if result.get("profile_version") == "node-build-output-v1" and "output_roots" in result:
        arrays.add("output_roots")
    if (
        set(result) != scalars | arrays
        or any(not isinstance(result[key], str) for key in scalars)
        or any(not isinstance(result[key], list) or not all(isinstance(v, str) for v in result[key]) for key in arrays)
        or result["profile_version"] not in profiles
        or not (
            result["backend"] in {"macos-seatbelt", "linux-bubblewrap"}
            # The Windows runner contains an installed Python interpreter, a
            # virtual environment's own interpreter running the project's
            # tests, or a staged local Node tool: a Vite build, a lint,
            # typecheck or format check, or a test run (Vitest, Jest or
            # node --test); only the build publishes anything back.
            or (
                result["backend"] == "windows-appcontainer"
                and sys.platform == "win32"
                and result["profile_version"]
                in {
                    "python-eval-readonly-v1",
                    "node-eval-readonly-v1",
                    "node-build-output-v1",
                    "node-tool-readonly-v1",
                    "vitest-readonly-v1",
                    "node-test-readonly-v1",
                    "pytest-readonly-v2",
                }
            )
        )
        or not result["command"]
        or not result["allowed_executables"]
    ):
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Invalid native restricted launch plan.")
    return RestrictedPytestPlan(
        profile_version=result["profile_version"],
        backend=result["backend"],
        backend_executable=Path(result["backend_executable"]),
        workspace=Path(result["workspace"]),
        cwd=Path(result["cwd"]),
        executable=Path(result["executable"]),
        command=tuple(result["command"]),
        allowed_executables=tuple(Path(v) for v in result["allowed_executables"]),
        denied_capabilities=tuple(result["denied_capabilities"]),
        read_only_roots=tuple(Path(v) for v in result.get("read_only_roots", ())),
        output_roots=tuple(Path(v) for v in result.get("output_roots", ())),
    )

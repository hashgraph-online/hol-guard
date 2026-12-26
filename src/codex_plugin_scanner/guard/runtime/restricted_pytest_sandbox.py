"""Operating-system sandbox construction and native execution for restricted pytest."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextvars import ContextVar
from pathlib import Path
from typing import TextIO

from ..native_restricted_pytest import restricted_native, run_restricted_backend
from .restricted_pytest_model import (
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
    READ_ONLY_ROOT_PROFILES,
    READ_ONLY_TEST_PROFILES,
    RestrictedPytestError,
    RestrictedPytestPlan,
)

# The names the command itself set in front of its program for the current
# run. A PYTHONPATH outside that set came from the agent's shell (a harness
# hook, for example), so the native filter drops its outside entries instead
# of refusing the run; a PYTHONPATH the command set stays strict.
COMMAND_SETTING_NAMES: ContextVar[frozenset[str]] = ContextVar("command_setting_names", default=frozenset())


def _restricted_environment(
    source: Mapping[str, str],
    *,
    workspace: Path,
    cwd: Path,
    private_home: Path,
    private_tmp: Path,
    allowed_executables: tuple[Path, ...],
    user_site_root: Path | None = None,
) -> dict[str, str]:
    source = dict(source)
    inherited_pythonpath = None
    if "PYTHONPATH" in source and "PYTHONPATH" not in COMMAND_SETTING_NAMES.get():
        inherited_pythonpath = os.pathsep.join(
            str(Path(item).expanduser()) if item else "" for item in source.pop("PYTHONPATH").split(os.pathsep)
        )
    fields: dict[str, object] = {
        "source": source,
        "workspace": workspace,
        "cwd": cwd,
        "private_home": private_home,
        "private_tmp": private_tmp,
        "allowed_executables": allowed_executables,
    }
    if user_site_root is not None:
        fields["user_site_root"] = user_site_root
    if inherited_pythonpath is not None:
        fields["inherited_pythonpath"] = inherited_pythonpath
    result = restricted_native("environment", fields, dict)
    if not all(isinstance(value, str) for value in result.values()):
        raise ValueError("Invalid native restricted environment reply")
    return result


def link_private_caches(private_tmp: Path, exec_roots: Sequence[Path] = ()) -> None:
    """Link the host caches a contained run reads into the tree it owns.

    Cargo takes its locks inside `CARGO_HOME`, so a contained run needs one it
    can write; the fetched crate sources it only reads stay where the host
    keeps them, linked in under the names cargo looks for. Nothing is linked
    when the native side grants no cache, and the plan's own executable roots
    decide that: a run the plan gave no cache to is not handed a link naming
    one either.
    """
    fields = {"private_tmp": private_tmp, "roots": list(exec_roots)}
    for entry in restricted_native("private_links", fields, list):
        link = Path(str(entry["link"]))
        link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            link.symlink_to(Path(str(entry["target"])), target_is_directory=True)


def _link_user_site(source: Mapping[str, str], private_home: Path) -> Path | None:
    """Link the user's own Python packages into the private HOME for reading."""

    target = restricted_native("user_site_link_target", {"source": dict(source)}, (str, type(None)))
    if target is None:
        return None
    library = private_home / "Library"
    library.mkdir(mode=0o700)
    (library / "Python").symlink_to(target, target_is_directory=True)
    return Path(target)


def _backend_argv(
    plan: RestrictedPytestPlan,
    *,
    private_root: Path,
    user_site_root: Path | None = None,
    box_marks: Mapping[str, object] | None = None,
) -> list[str]:
    if plan.output_roots:
        if plan.profile_version != "node-build-output-v1":
            raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Unexpected output grants.")
        from .restricted_node_tool import validate_build_output_root

        for path in plan.output_roots:
            validate_build_output_root(path, workspace=plan.workspace, cwd=plan.cwd, arguments=plan.command)
    if plan.read_only_roots and plan.profile_version not in READ_ONLY_ROOT_PROFILES:
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Unexpected extra read grants.")
    if plan.backend == "macos-seatbelt":
        profile = _macos_profile(plan, private_root=private_root, user_site_root=user_site_root, box_marks=box_marks)
        return [str(plan.backend_executable), "-p", profile, "--", *plan.command]
    if plan.backend != "linux-bubblewrap":
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Unexpected restricted backend.")
    return _bubblewrap_argv(plan, private_root=private_root)


def _profile_fields(plan: RestrictedPytestPlan, private_root: Path) -> Mapping[str, object]:
    return {
        key: getattr(plan, key)
        for key in (
            "profile_version",
            "workspace",
            "cwd",
            "allowed_executables",
            "read_only_roots",
            "output_roots",
            "command",
            "backend_executable",
        )
    } | {"private_root": private_root}


def _macos_profile(
    plan: RestrictedPytestPlan,
    *,
    private_root: Path,
    user_site_root: Path | None = None,
    box_marks: Mapping[str, object] | None = None,
) -> str:
    fields = {**_profile_fields(plan, private_root), **(box_marks or {})}
    if user_site_root is not None:
        fields["user_site_root"] = user_site_root
    return restricted_native("macos_profile", fields, str)


def _bubblewrap_argv(plan: RestrictedPytestPlan, *, private_root: Path) -> list[str]:
    if plan.profile_version in READ_ONLY_TEST_PROFILES:
        from .restricted_linux_namespace import linux_readonly_argv

        return linux_readonly_argv(plan, private_root=private_root)
    return restricted_native("bubblewrap_argv", _profile_fields(plan, private_root), list)


def _run_backend_process(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_seconds: int,
    cwd: Path | None = None,
    stdout_capture: bytearray | None = None,
    stdout_cut: Callable[[], object] | None = None,
    node_virtual_address_space: bool = False,
    merge_stderr: bool = False,
    write_denial_note: str | Callable[[Iterable[bytes]], str | None] | None = None,
) -> int:
    result = run_restricted_backend(
        {
            "command": list(argv),
            "environment": dict(env),
            "cwd": cwd or Path.cwd(),
            "timeout_seconds": timeout_seconds,
            "node_virtual_address_space": node_virtual_address_space,
            "merge_stderr": merge_stderr,
        }
    )
    if stdout_capture is None:
        _write_sandbox_text(result["stdout"]["text"], sys.stdout)
    else:
        stdout_capture.extend(result["stdout"]["bytes"])
        if stdout_cut is not None and result["stdout"]["truncated"]:
            stdout_cut()
    if not merge_stderr:
        _write_sandbox_text(result["stderr"]["text"], sys.stderr)
    if result["timed_out"]:
        raise RestrictedPytestError(
            "pytest_restricted_timeout",
            f"Restricted pytest exceeded its {timeout_seconds}-second execution deadline.",
            exit_code=124,
        )
    code = result["exit_code"]
    if code != 0 and write_denial_note is not None:
        outputs = [result["stdout"]["bytes"]]
        if not merge_stderr:
            outputs.append(result["stderr"]["bytes"])
        if callable(write_denial_note):
            note = write_denial_note(outputs)
        elif result["write_denied"]:
            note = write_denial_note
        else:
            note = None
        if note is not None:
            _write_sandbox_text(f"\n[HOL Guard] {note}\n", sys.stdout if merge_stderr else sys.stderr)
    return code


def _write_sandbox_text(text: str, destination: TextIO) -> None:
    encoding = getattr(destination, "encoding", None) or "utf-8"
    destination.write(text.encode(encoding, errors="replace").decode(encoding))
    destination.flush()

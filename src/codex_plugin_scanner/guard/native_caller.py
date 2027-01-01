"""The identity of the Guard process that asks the native runtime.

The resident cannot see which interpreter or package sent a request, so every
``harness_adapter`` request carries these facts once, in its context. The
native runtime derives each launcher, hook argv and package path from them.
"""

from __future__ import annotations

import functools
import importlib.metadata
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus

#: Set once a frozen Guard installs its launch contract
#: (``install_frozen_codex_runtime``): it is then its own interpreter.
_frozen_contract = False


def install_frozen_contract() -> None:
    """Report this process as a frozen Guard from now on."""
    global _frozen_contract
    _frozen_contract = True


def frozen_contract_active() -> bool:
    """Whether this caller authenticates as the frozen executable."""
    from .frozen_runtime_commands import is_frozen_guard_runtime

    return _frozen_contract or is_frozen_guard_runtime()


def hook_python() -> str:
    """The interpreter a hook relaunches: a frozen Guard by its resolved bytes
    (the hook manifest authenticates exactly those), else this interpreter."""
    executable = Path(sys.executable).expanduser()
    if frozen_contract_active():
        return str(executable.resolve(strict=True))
    return str(executable.absolute())


@dataclass(frozen=True)
class _LauncherFacts:
    python: str
    root: str
    frozen: str | None
    windows: bool
    # Only a cache miss needs a process budget. Never reuse a failed lookup.
    deadline: float | None = field(compare=False)


def contained_sink_command_prefix(
    python_executable: str | None = None, package_root: Path | None = None, *, deadline: float | None = None
) -> tuple[str, ...]:
    """Send the current launcher facts to the native command builder."""
    from .stable_guard_cli import resolve_frozen_guard_cli

    return _contained_cli_command(
        _LauncherFacts(
            python_executable or sys.executable,
            str(package_root or Path(__file__).parents[2]),
            resolve_frozen_guard_cli() if getattr(sys, "frozen", False) else None,
            sys.platform == "win32",
            deadline,
        )
    )


@functools.lru_cache(maxsize=64)
def _contained_cli_command(facts: _LauncherFacts) -> tuple[str, ...]:
    from .mdm.runtime_request import runtime_answer

    limit = time.monotonic() + 2.0
    answer = runtime_answer(
        "contained-cli-command-v1",
        "hook-launch",
        {
            "op": "contained_cli_command",
            "python": facts.python,
            "package_root": facts.root,
            "frozen_cli": facts.frozen,
            "windows": facts.windows,
        },
        output_limit=1024 * 1024,
        deadline=min(limit, facts.deadline) if facts.deadline is not None else limit,
        bounded_input=True,
        allow_bundled_helper=True,
    )
    command = answer.get("command") if answer is not None else None
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) and arg for arg in command):
        raise RuntimeError("the native runtime is unavailable to build the contained command")
    return tuple(command)


def _native_runtime(deadline: float | None = None) -> dict[str, object] | None:
    """The validated native runtime the native side launches hooks and MCP
    relays through: its path, size, digest and features, or None."""
    from .native_runtime import native_runtime_status

    return runtime_facts(
        native_runtime_status() if deadline is None else native_runtime_status(deadline_monotonic=deadline)
    )


def runtime_facts(status: NativeRuntimeStatus) -> dict[str, object] | None:
    """Serialize the verified identity of the runtime selected for this call."""
    identity = status.identity
    if not status.available or not status.compatible or identity is None or status.capabilities is None:
        return None
    return {
        "path": str(identity.path),
        "size": identity.size,
        "sha256": identity.sha256,
        "features": sorted(status.capabilities.features),
        "bundled": status.manifest is not None,
    }


def _distribution_location(distribution: importlib.metadata.Distribution | None) -> str | None:
    if distribution is None:
        return None
    try:
        return str(Path(str(distribution.locate_file(""))).absolute())
    except (OSError, RuntimeError):
        return None


def _distribution(name: str) -> importlib.metadata.Distribution | None:
    try:
        return importlib.metadata.distribution(name)
    except importlib.metadata.PackageNotFoundError:
        return None


@functools.lru_cache(maxsize=1)
def _attest_facts() -> dict[str, object]:
    """Where this interpreter's package and distributions live, which only
    the running Python can read. The native runtime runs the interpreter
    isolated and accepts it only when its imports agree with these facts."""
    import codex_plugin_scanner

    from ..version import __version__

    package_file = getattr(codex_plugin_scanner, "__file__", None)
    if not isinstance(package_file, str) or not package_file:
        return {"error": "guard_hook_python_active_package_unavailable"}
    hol: dict[str, object] | None = None
    hol_distribution = _distribution("hol-guard")
    if hol_distribution is not None:
        hol_root = _distribution_location(hol_distribution)
        if hol_root is None:
            return {"error": "guard_hook_python_hol_guard_distribution_unavailable"}
        entry_points = {
            item.name: item.value for item in hol_distribution.entry_points if item.group == "console_scripts"
        }
        hol = {
            "root": hol_root,
            "version": str(hol_distribution.version),
            "entry_point": entry_points.get("hol-guard"),
            "direct_url": hol_distribution.read_text("direct_url.json") or None,
        }
    return {
        "package_file": str(Path(package_file).absolute()),
        "package_root": None,
        "version": __version__,
        "cryptography_root": _distribution_location(_distribution("cryptography")),
        "hol": hol,
    }


def caller_identity(*, deadline: float | None = None) -> dict[str, object]:
    """This process's interpreter, frozen state, launchers, package root and version."""
    from ..version import __version__
    from .stable_guard_cli import (
        frozen_cli_path_is_runnable,
        frozen_launcher_is_prune_safe,
        guard_cli_launcher,
        prune_safe_cli_executable,
        resolve_frozen_guard_cli,
    )

    executable = Path(sys.executable).expanduser()
    frozen = frozen_contract_active()
    absolute = str(executable.absolute())
    frozen_launcher = resolve_frozen_guard_cli() if frozen else None
    return {
        "executable": absolute,
        "executable_resolved": str(executable.resolve(strict=frozen)),
        "frozen": frozen,
        "launcher": guard_cli_launcher(),
        "frozen_launcher": frozen_launcher,
        "launcher_prune_safe": frozen_launcher is not None and frozen_launcher_is_prune_safe(frozen_launcher),
        "launcher_runnable": frozen_launcher is not None and frozen_cli_path_is_runnable(Path(frozen_launcher)),
        "cli_executable": prune_safe_cli_executable(absolute) if frozen else absolute,
        "package_root": str(Path(__file__).resolve().parents[2]),
        "version": __version__,
        "windows_base_prefix": sys.base_prefix if sys.platform == "win32" else None,
        "native_runtime": _native_runtime() if deadline is None else _native_runtime(deadline),
        "attest_facts": None if frozen else _attest_facts(),
    }

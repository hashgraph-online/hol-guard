"""Contain the running Windows bootstrap in a Job Object the native runtime holds."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from .codex_hook_launch_runtime import native_launcher_path
from .native_hook_availability import offline_availability
from .native_process_stop_scope import native_process_lease

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeIdentity


def assign_current_process_to_windows_hook_job(
    *,
    allow_breakaway: bool = False,
    verified_runtime: NativeRuntimeIdentity | None = None,
) -> subprocess.Popen[bytes]:
    """Have the native runtime put this process in a kill-on-close job before it spawns anything.

    The job lives as long as the returned holder: the holder ends it when its
    stdin closes, which also happens when this process dies. Keep the holder
    referenced for the life of the process.

    A recovery caller that already verified its installed bundle can use that
    identity for the holder so capability probing waits until containment.
    """
    if os.name != "nt":
        raise OSError("Windows Job Objects are unavailable")
    launcher = str(verified_runtime.path) if verified_runtime is not None else native_launcher_path()
    if launcher is None:
        raise OSError("the native runtime is unavailable to contain this process")
    return native_process_lease(Path(launcher), offline_availability()["job_lease"], allow_breakaway)


__all__ = ["assign_current_process_to_windows_hook_job"]

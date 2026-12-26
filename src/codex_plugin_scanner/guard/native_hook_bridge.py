"""Selection of the native runtime as a hook launcher."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .native_runtime import NativeRuntimeIdentity


def native_hook_bridge_executable(
    feature: str,
    *,
    guard_home: Path | None = None,
    deadline_monotonic: float | None = None,
    no_stand_in: bool = False,
) -> Path | None:
    """The validated native runtime when it advertises ``feature``.

    A native hook bridge lets the harness start the compiled runtime instead
    of a Python interpreter for each hook call. A frozen build's bundled
    runtime can live in a per-launch extraction directory, so a frozen build
    names the verified copy under ``guard_home`` instead, and keeps its own
    launcher when no Guard home is given or the copy cannot be published.

    ``no_stand_in`` refuses another runtime in place of a forced one that is
    there and cannot be used.
    """

    frozen = bool(getattr(sys, "frozen", False))
    if frozen and guard_home is None:
        return None
    from .native_runtime import native_runtime_status

    status = native_runtime_status(deadline_monotonic=deadline_monotonic)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or feature not in status.capabilities.features
    ):
        return None
    if no_stand_in and status.mode == "force" and not _is_forced_runtime(status.identity):
        return None
    if not frozen:
        return status.identity.path
    if guard_home is None:
        return None
    from .native_runtime_durable import durable_hook_runtime

    return durable_hook_runtime(status.identity, guard_home)


def _is_forced_runtime(identity: NativeRuntimeIdentity) -> bool:
    """Whether ``identity`` is the runtime ``HOL_GUARD_NATIVE_BINARY`` names.

    A name that leads to no file, such as one an update removed, chooses nothing.
    """

    from .native_runtime import _NATIVE_BINARY_ENV, _resolved_candidate_path

    forced = Path(os.environ.get(_NATIVE_BINARY_ENV) or "").expanduser()
    return not forced.is_absolute() or not forced.is_file() or _resolved_candidate_path(forced) == identity.path


__all__ = ["native_hook_bridge_executable"]

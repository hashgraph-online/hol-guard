"""Authenticate a new bundled runtime for an already-loaded Pi extension."""

from __future__ import annotations

import os

from ..version import __version__
from .native_daemon_launch_environment import SOURCE_COMPILER_ENV_KEYS
from .native_runtime import native_runtime_status


def prepare_after_upgrade(previous_version: str) -> None:
    """Keep the old pin from authorizing a replacement executable directly."""
    if not previous_version or previous_version == __version__:
        raise RuntimeError("Guard could not verify a replacement bundled runtime for Pi recovery.")
    # The bootstrapped interpreter can verify its own installed package.
    # Do not let an override stand in for that package after the pin changes.
    for key in ("HOL_GUARD_NATIVE_BINARY", *SOURCE_COMPILER_ENV_KEYS):
        os.environ.pop(key, None)
    os.environ["HOL_GUARD_NATIVE"] = "auto"
    status = native_runtime_status()
    if not status.available or not status.compatible or status.manifest is None:
        raise RuntimeError("Guard could not verify the installed bundled runtime for Pi recovery.")

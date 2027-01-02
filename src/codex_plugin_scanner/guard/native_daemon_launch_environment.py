"""Launch environment fields for the selected daemon manager."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeIdentity

LAUNCHER_ENV_FEATURE = "daemon-manage-launcher-env-facts-v1"
DESKTOP_ENV_KEYS = ("HOL_GUARD_DESKTOP", "HOL_GUARD_DESKTOP_RUNTIME_OWNER", "HOL_GUARD_DESKTOP_VERSION")
# The native launcher keeps these only when absolute; see TOOLCHAIN_HOME_KEYS.
TOOLCHAIN_HOME_ENV_KEYS = ("CARGO_HOME", "RUSTUP_HOME")
SOURCE_COMPILER_ENV_KEYS = ("HOL_GUARD_NATIVE_SOURCE_COMPILER", "HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER")
LAUNCHER_ENV_KEYS = frozenset(
    {
        "APPDATA",
        "COMSPEC",
        "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS",
        "HOME",
        "HOL_GUARD_NATIVE_CONTAINED_SINK",
        *DESKTOP_ENV_KEYS,
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOCALAPPDATA",
        "LOGNAME",
        "PATH",
        "PATHEXT",
        "SHELL",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERNAME",
        "USERPROFILE",
        "WINDIR",
    }
)


class _LegacyEnvironment(Protocol):
    def __call__(self, *, home_dir: Path | None, guard_home: Path, executable: Path | None) -> dict[str, str]: ...


def prepare_bundled_recovery_after_upgrade(previous_version: str) -> NativeRuntimeIdentity:
    """Check the replacement bundle without spawning a capability probe."""
    from ..version import __version__
    from .native_runtime import _bundled_runtime_candidate, _manifest_for_bundled_identity, _validate_binary

    if not previous_version or previous_version == __version__:
        raise RuntimeError("Guard could not verify a replacement bundled runtime for Pi recovery.")
    for key in ("HOL_GUARD_NATIVE_BINARY", *SOURCE_COMPILER_ENV_KEYS):
        os.environ.pop(key, None)
    os.environ["HOL_GUARD_NATIVE"] = "auto"
    identity = _validate_binary(_bundled_runtime_candidate())
    if identity is None or _manifest_for_bundled_identity(identity)[0] is None:
        raise RuntimeError("Guard could not verify the installed bundled runtime for Pi recovery.")
    return identity


def launch_environment_fields(
    op: str,
    guard_home: Path,
    extra: Mapping[str, object],
    features: tuple[str, ...],
    *,
    legacy_environment: _LegacyEnvironment,
) -> dict[str, object]:
    """Fill the environment fields understood by the admitted manager."""
    from .native_runtime import native_mode

    executable = extra.get("executable")
    if LAUNCHER_ENV_FEATURE not in features:
        home_dir = extra.get("home_dir")
        env = legacy_environment(
            home_dir=Path(home_dir) if isinstance(home_dir, str) else None,
            guard_home=guard_home,
            executable=Path(executable) if isinstance(executable, str) else None,
        )
        fields: dict[str, object] = {"launcher_env": env}
        if op in {"schedule_ensure", "schedule_recovery"}:
            fields["worker_env"] = env
        return fields
    passed = LAUNCHER_ENV_KEYS.union(SOURCE_COMPILER_ENV_KEYS, TOOLCHAIN_HOME_ENV_KEYS, {"HOL_GUARD_NATIVE_BINARY"})
    return {
        "launcher_environment": {
            "frozen_launcher": getattr(sys, "frozen", False) is True or executable is not None,
            "idle_guard_home": str(guard_home),
            "native_mode": native_mode(),
            "inherited": {key: value for key, value in os.environ.items() if key.upper() in passed},
        }
    }

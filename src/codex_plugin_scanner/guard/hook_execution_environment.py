"""Bounded execution context captured by the outer host hook bridge."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Mapping

HOOK_EXECUTION_ENVIRONMENT_KEY = "guard_execution_environment"
# Present-but-empty pager variables still select Git's pager (empty disables it).
_PAGER_NAMES = ("GIT_PAGER", "PAGER")
# Loader search paths are stamped by value so the native check can prove each
# directory. Injection variables (LD_PRELOAD, DYLD_INSERT_LIBRARIES) are not.
LIBRARY_SEARCH_PATH_NAMES = (
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
)
# Harness bookkeeping set part way through a session, which nothing executed
# reads. Mirrors `HARNESS_BOOKKEEPING_ENV` in the native stamp, so a contained
# run stamps the environment exactly as the hook bridge did.
_HARNESS_BOOKKEEPING_NAMES = frozenset({"CURSOR_TRANSCRIPT_PATH"})
_MAX_INERT_GIT_CONFIG_ENTRIES = 8
_CLI_ENVIRONMENT_LOOKUP_SECONDS = 0.25


def _environment_identity(environment: Mapping[str, str]) -> tuple[list[str], str]:
    active = {key: value for key, value in environment.items() if value and key not in _HARNESS_BOOKKEEPING_NAMES}
    names = sorted(set(active) | {name for name in _PAGER_NAMES if name in environment})
    digest = hashlib.sha256(json.dumps(active, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return names, digest


def cli_hook_environment_inputs() -> tuple[dict[str, str], dict[str, object]] | None:
    """Send only the lookup inputs and retain the full commitment in the caller."""

    environment = os.environ.copy()
    names = (
        "PATH",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "NODE_OPTIONS",
        "CARGO_HOME",
        "APPDATA",
        *_PAGER_NAMES,
        *LIBRARY_SEARCH_PATH_NAMES,
        *(f"GIT_CONFIG_KEY_{index}" for index in range(_MAX_INERT_GIT_CONFIG_ENTRIES)),
    )
    inputs = {name: environment[name] for name in names if name in environment}
    for index in range(_MAX_INERT_GIT_CONFIG_ENTRIES):
        name = f"GIT_CONFIG_VALUE_{index}"
        if name in environment:
            inputs[name] = ""
    try:
        for value in inputs.values():
            value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    environment_names, environment_digest = _environment_identity(environment)
    return inputs, {"environment_names": environment_names, "environment_digest": environment_digest}


def unverified_environment() -> dict[str, object]:
    """Retain the commitment without asserting any native exemptions.

    Older runtimes and unencodable inputs cannot establish safe pagers,
    loader paths or other overrides. Keep their names visible to review.
    """
    environment = os.environ.copy()
    names, digest = _environment_identity(environment)
    return {
        "path": environment.get("PATH", ""),
        "home": environment.get("HOME"),
        "xdg_config_home": environment.get("XDG_CONFIG_HOME") or None,
        "environment_names": names,
        "environment_digest": digest,
        "git_pager_disabled": False,
        "pager_disabled": False,
        "git_config_no_system": False,
        "library_search_paths": {},
    }


def current_hook_execution_environment(*, deadline: float) -> dict[str, object]:
    """Project the local caller's stamp within an existing review deadline."""

    from .native_payload_facts import native_cli_hook_admission

    started = time.monotonic()
    if started < deadline:
        admission = native_cli_hook_admission(
            {},
            started_at=started,
            capture_environment=True,
            deadline=min(deadline, started + _CLI_ENVIRONMENT_LOOKUP_SECONDS),
        )
        if admission.environment is not None:
            return admission.environment
    return unverified_environment()


def collect_hook_execution_environment() -> dict[str, object]:
    """Project a standalone stamp through the same Rust command as CLI admission."""
    from .native_payload_facts import native_cli_hook_admission

    environment = native_cli_hook_admission({}, started_at=time.monotonic(), capture_environment=True).environment
    return environment if environment is not None else unverified_environment()

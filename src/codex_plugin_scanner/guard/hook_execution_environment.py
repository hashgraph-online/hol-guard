"""Bounded execution context captured by the outer host hook bridge."""

from __future__ import annotations

import hashlib
import json
import os
import re
import string
from collections.abc import Mapping

HOOK_EXECUTION_ENVIRONMENT_KEY = "guard_execution_environment"
# Present-but-empty pager variables still select Git's pager (empty disables it).
_PAGER_NAMES = ("GIT_PAGER", "PAGER")
_GIT_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
# Loader search paths are stamped by value so the native check can prove each
# directory. Injection variables (LD_PRELOAD, DYLD_INSERT_LIBRARIES) are not.
LIBRARY_SEARCH_PATH_NAMES = (
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
)
_MAX_STAMPED_PATH_BYTES = 32 * 1024
# Harness bookkeeping set part way through a session, which nothing executed
# reads. Mirrors `HARNESS_BOOKKEEPING_ENV` in the native stamp, so a contained
# run stamps the environment exactly as the hook bridge did.
_HARNESS_BOOKKEEPING_NAMES = frozenset({"CURSOR_TRANSCRIPT_PATH"})
# Git pages through `less` when no pager is configured, so an explicit `less`
# adds no execution surface beyond the default. Only flags that take no
# argument are accepted; -o/-O/-k/-T and similar name files. Cursor's agent
# terminal exports a pager that keeps the first 10000 lines and prints them:
# a fixed script that finds `sh`, `head` and `cat` on the same PATH Git would
# search for `less`, and writes only to the terminal.
_DEFAULT_EQUIVALENT_PAGER = re.compile(
    r"(?:cat|less(?: -[ABCEFGIJKLMNQRSUVWXacdefgimnqrsuw~]+)*"
    r'|sh -c "head -n 10000 [|] cat")?'
)
# `NODE_OPTIONS` flags that only size the heap, change diagnostics or expose
# an engine API; none loads code, reads a file or opens a port. The pattern has no backslash or
# brace so generated hook sources can embed it unchanged. The rule itself is
# owned by `guard_contracts::node_options_inert`; these senders run inside the
# host before Guard's runtime is reached, so they carry a copy that
# tests/test_hook_node_options_inert.py holds to the Rust test table.
_INERT_NODE_OPTION = (
    "--(?:(?:no[-_]warnings|no[-_]deprecation|enable[-_]source[-_]maps"
    "|experimental[-_]vm[-_]modules"
    "|trace[-_]warnings|trace[-_]deprecation|trace[-_]uncaught)"
    "|(?:max[-_]old[-_]space[-_]size|max[-_]semi[-_]space[-_]size|stack[-_]trace[-_]limit)=[0-9]+)"
)
INERT_NODE_OPTIONS_PATTERN = f" *{_INERT_NODE_OPTION}(?: +{_INERT_NODE_OPTION})* *"


def node_options_inert(value: str | None) -> bool:
    """Report a NODE_OPTIONS value that holds only heap, diagnostic and engine-API flags."""
    return value is not None and re.fullmatch(INERT_NODE_OPTIONS_PATTERN, value) is not None


def git_config_no_system_enabled(value: str | None) -> bool:
    """Match Git's accepted truthy spellings for GIT_CONFIG_NOSYSTEM."""
    return value is not None and value.casefold() in _GIT_TRUE_VALUES


def pager_default_equivalent(value: str | None) -> bool:
    """Report a pager variable that cannot run more than Git's default pager."""
    return value is not None and _DEFAULT_EQUIVALENT_PAGER.fullmatch(value) is not None


def _loader_value_fits(value: str | None) -> bool:
    """Keep a loader value only when its UTF-8 size is within the native bound.

    POSIX surfaces non-UTF-8 environment bytes as surrogate escapes. Measuring
    those with a strict encode raises, so the stamp omits the value and leaves
    the name in the environment-name set.
    """
    if not value:
        return False
    try:
        return len(value.encode()) <= _MAX_STAMPED_PATH_BYTES
    except UnicodeEncodeError:
        return False


def cargo_home_default(home: str | None, cargo_home: str | None) -> bool:
    """Report whether CARGO_HOME names the directory Cargo reads anyway.

    The verdict is owned by `guard_contracts::cargo_home_default`; this sender
    only mirrors it so a Python-stamped hook and a Rust-stamped one agree.
    """
    if not cargo_home or not home:
        return False
    home, cargo_home = (_spelled(home), _spelled(cargo_home))
    return bool(home) and cargo_home == f"{home}/.cargo"


_ASCII_LOWERCASE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _spelled(path: str) -> str:
    """Windows spells a directory with either separator and any letter case."""
    if os.name == "nt":
        # ASCII letters only, as the native receiver and the Pi sender fold them.
        return path.replace("\\", "/").rstrip("/").translate(_ASCII_LOWERCASE)
    return path.rstrip("/")


_INERT_GIT_CONFIG_KEYS = frozenset({"core.quotepath"})
_MAX_INERT_GIT_CONFIG_ENTRIES = 8


def git_config_environment_inert(environment: Mapping[str, str]) -> bool:
    """Report whether the GIT_CONFIG_COUNT entries only set core.quotePath.

    The verdict is owned by `guard_contracts::git_config_environment_inert`;
    this sender only mirrors it so a Python-stamped hook and a Rust-stamped one
    agree.
    """
    count = environment.get("GIT_CONFIG_COUNT")
    if count is None or not (1 <= len(count) <= 2) or not all("0" <= char <= "9" for char in count):
        return False
    if int(count) > _MAX_INERT_GIT_CONFIG_ENTRIES:
        return False
    return all(
        _inert_git_config_key(environment.get(f"GIT_CONFIG_KEY_{index}", ""))
        and f"GIT_CONFIG_VALUE_{index}" in environment
        for index in range(int(count))
    )


def _inert_git_config_key(key: str) -> bool:
    # Git folds configuration names with ASCII rules, as the Rust verdict does.
    # `str.lower()` alone would also fold non-ASCII letters, such as the Kelvin
    # sign, into ASCII ones.
    return key.isascii() and key.lower() in _INERT_GIT_CONFIG_KEYS


def library_search_paths() -> dict[str, str]:
    """Return the exported loader search paths that fit the native path bound."""
    return {
        name: value
        for name in LIBRARY_SEARCH_PATH_NAMES
        if (value := os.environ.get(name)) and _loader_value_fits(value)
    }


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
        "XDG_CONFIG_HOME",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "NODE_OPTIONS",
        "CARGO_HOME",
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
    if len(json.dumps(inputs)) > 448 * 1024:
        return None
    environment_names, environment_digest = _environment_identity(environment)
    return inputs, {"environment_names": environment_names, "environment_digest": environment_digest}


def collect_hook_execution_environment() -> dict[str, object]:
    """Declare lookup inputs with an opaque sender commitment, not a signature.

    Native contracts own bounds validation. Withheld environment values cannot
    be recomputed by the receiver, and Unicode names are not silently dropped.
    """
    environment_names, environment_digest = _environment_identity(os.environ)
    stamp: dict[str, object] = {
        "path": os.environ.get("PATH", ""),
        "home": os.environ.get("HOME"),
        "git_pager_disabled": pager_default_equivalent(os.environ.get("GIT_PAGER")),
        "pager_disabled": pager_default_equivalent(os.environ.get("PAGER")),
        "environment_names": environment_names,
        "xdg_config_home": os.environ.get("XDG_CONFIG_HOME") or None,
        "git_config_no_system": git_config_no_system_enabled(os.environ.get("GIT_CONFIG_NOSYSTEM")),
        "library_search_paths": library_search_paths(),
        "environment_digest": environment_digest,
    }
    # Present only when true, so stamps from hosts without it stay unchanged.
    if node_options_inert(os.environ.get("NODE_OPTIONS")):
        stamp["node_options_inert"] = True
    if cargo_home_default(os.environ.get("HOME"), os.environ.get("CARGO_HOME")):
        stamp["cargo_home_default"] = True
    if git_config_environment_inert(os.environ):
        stamp["git_config_environment_inert"] = True
    return stamp

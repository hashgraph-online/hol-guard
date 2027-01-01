"""Fast path for the sandbox launches Guard's hooks write.

A hook rewrites an admitted command to `execute-contained-test` with its full
set of options, so this child starts once for every sandboxed command that has
no native sink. Building the Guard command parser, importing the command hub
and loading the configuration and synced policy added seconds before the
sandbox work began, and the handler uses none of them: the running Guard
authority decides the call again from the exact request. No lifecycle approval
gate applies to this command.

The store's first native call needs the runtime status, a hash of the packaged
runtime and a capability probe. That starts here on its own thread, beside the
imports, and the store waits for it.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

CONTAINED_LAUNCH_COMMAND = "execute-contained-test"
_HARNESSES = ("omp", "pi", "zcode", "claude-code", "codex", "cursor")
_REQUIRED = frozenset({"--harness", "--home", "--guard-home", "--workspace", "--request-file", "--request-sha256"})
_OPTIONAL = frozenset({"--timeout-seconds"})


def add_contained_launch_arguments(parser: argparse.ArgumentParser) -> None:
    """The options this command takes besides the common home and workspace."""

    parser.add_argument("--harness", choices=_HARNESSES, default="omp")
    parser.add_argument("--request-file", required=True)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=30 * 60)


def _launch_options(argv: Sequence[str]) -> list[str] | None:
    """The options of the exact launch a hook writes, or None for any other shape."""

    tokens = list(argv)
    if tokens[:1] == ["guard"]:
        tokens = tokens[1:]
    if tokens[:1] != [CONTAINED_LAUNCH_COMMAND]:
        return None
    options = tokens[1:]
    names, values = options[::2], options[1::2]
    if (
        len(names) != len(values)
        or len(set(names)) != len(names)
        or not set(names) >= _REQUIRED
        or not set(names) <= _REQUIRED | _OPTIONAL
        or any(not value or value.startswith("-") for value in values)
    ):
        return None
    return options


def is_contained_launch_fast_path_argv(argv: Sequence[str]) -> bool:
    """Return True for the launch a hook writes; help and other shapes stay on argparse."""

    return _launch_options(argv) is not None


def run_contained_launch_cli(argv: Sequence[str]) -> int:
    """Run one admitted sandbox launch for the homes and workspace it names."""

    options = _launch_options(argv)
    if options is None:
        print("This sandbox launch is missing required options.", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog=CONTAINED_LAUNCH_COMMAND, add_help=False, allow_abbrev=False)
    for name in ("--home", "--guard-home", "--workspace"):
        parser.add_argument(name, required=True)
    add_contained_launch_arguments(parser)
    parser.set_defaults(guard_command=CONTAINED_LAUNCH_COMMAND)
    args = parser.parse_args(options)

    from .desktop_daemon_workers import _start_runtime_status, wait_for_early_runtime_status

    _start_runtime_status()
    from ..config import resolve_guard_home
    from ..harness_context import HarnessContext
    from ..native_context import bind_context_digest_home
    from ..store import GuardStore
    from .commands_dispatch_contained import _run_guard_execute_contained_test_command
    from .workspace_paths import _normalize_explicit_workspace_path

    home_dir = Path(args.home).expanduser().resolve()
    guard_home = resolve_guard_home(args.guard_home)
    # The command router binds this for every subcommand; the sandbox's digest
    # calls resolve against the same home.
    bind_context_digest_home(guard_home)
    workspace = _normalize_explicit_workspace_path(args.workspace)
    context = HarnessContext(
        home_dir=home_dir,
        workspace_dir=workspace,
        guard_home=guard_home,
        home_override_explicit=True,
        workspace_override_explicit=True,
    )
    wait_for_early_runtime_status()
    try:
        store = GuardStore(guard_home, source="default", prime_policy_integrity=False, allow_system_keyring=False)
    except (TimeoutError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return _run_guard_execute_contained_test_command(
        args, guard_home=guard_home, workspace=workspace, context=context, store=store
    )


__all__ = [
    "CONTAINED_LAUNCH_COMMAND",
    "add_contained_launch_arguments",
    "is_contained_launch_fast_path_argv",
    "run_contained_launch_cli",
]

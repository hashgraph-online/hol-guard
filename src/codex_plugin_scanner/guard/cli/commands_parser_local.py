"""Guard CLI parser local command groups."""

# fmt: off
# ruff: noqa: F403, F405, I001

from __future__ import annotations

import argparse

from ...argparse_utils import FriendlyArgumentParser
from ..models import GUARD_ACTION_VALUES
from .commands_parser_approvals import add_approval_parser
from .commands_parser_constants import DEFAULT_ALIAS_NAME, DEFAULT_GUARD_CONNECT_URL, DEFAULT_GUARD_SYNC_URL
from .commands_parser_helpers import *
from .contained_launch import add_contained_launch_arguments
from .extension_offline_commands import configure as configure_offline

def _configure_run_parsers(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    run_parser = guard_subparsers.add_parser("run", help="Evaluate local policy, then launch the harness")
    run_parser.add_argument("harness")
    _add_guard_common_args(run_parser)
    run_parser.add_argument("--json", action="store_true")
    run_parser.add_argument("--dry-run", action="store_true")
    run_parser.add_argument("--default-action", choices=GUARD_ACTION_VALUES)
    run_parser.add_argument(
        "--grok-executable",
        help=(
            "Select and register an absolute Grok executable path. Required once for trusted custom "
            "installations that are not in a standard install root."
        ),
    )
    run_parser.add_argument("--arg", dest="passthrough_args", action="append", default=[])

    run_shim_parser = guard_subparsers.add_parser("run-shim", help=argparse.SUPPRESS)
    _add_guard_common_args(run_shim_parser)
    run_shim_parser.add_argument("harness")
    run_shim_parser.add_argument("passthrough_args", nargs=argparse.REMAINDER)
    run_shim_parser.set_defaults(json=False, dry_run=False, default_action=None, grok_executable=None)

def _configure_guard_local_parsers(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    from .command_grammar import configure_grammar

    configure_grammar(
        "local",
        guard_subparsers,
        symbols={
            'DEFAULT_ALIAS_NAME': DEFAULT_ALIAS_NAME,
            'DEFAULT_GUARD_CONNECT_URL': DEFAULT_GUARD_CONNECT_URL,
            'DEFAULT_GUARD_SYNC_URL': DEFAULT_GUARD_SYNC_URL,
            'FriendlyArgumentParser': FriendlyArgumentParser,
            '_guard_http_url': _guard_http_url,
            'float': float,
            'int': int,
        },
        helpers={
            '_add_aibom_cli_args': _add_aibom_cli_args,
            '_add_guard_cisco_mode_arg': _add_guard_cisco_mode_arg,
            '_add_guard_common_args': _add_guard_common_args,
            '_configure_run_parsers': _configure_run_parsers,
            'add_approval_parser': add_approval_parser,
            'add_contained_launch_arguments': add_contained_launch_arguments,
            'configure_offline': configure_offline,
        },
    )

__all__ = [
    "_configure_guard_local_parsers",
]

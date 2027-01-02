"""Guard CLI parser cloud and hidden command groups."""

# fmt: off
# ruff: noqa: F403, F405, I001

from __future__ import annotations

import argparse

from ...argparse_utils import FriendlyArgumentParser
from ..models import GUARD_ACTION_VALUES
from .commands_parser_constants import _SERVICE_RUNTIME_CHOICES, DEFAULT_GUARD_CONNECT_URL, DEFAULT_GUARD_SYNC_URL
from .commands_parser_helpers import *
from .codebase_commands import configure_codebases_parser
from .commands_parser_cloud_actions import cloud_workspace_id
from .inventory_list_commands import configure_inventory_list_parser

def _add_cloud_review_connect_consent(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--enable-cloud-review",
        action="store_true",
        help=(
            "After successful sign-in, allow authorized Guard Cloud reviewers to approve or keep blocked "
            "one exact request already paused on this device. This cannot create reusable policy or bypass "
            "an immutable block."
        ),
    )

def _configure_guard_cloud_parsers(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    from .command_grammar import configure_grammar

    configure_grammar(
        "cloud",
        guard_subparsers,
        symbols={
            'DEFAULT_GUARD_CONNECT_URL': DEFAULT_GUARD_CONNECT_URL,
            'DEFAULT_GUARD_SYNC_URL': DEFAULT_GUARD_SYNC_URL,
            'FriendlyArgumentParser': FriendlyArgumentParser,
            'GUARD_ACTION_VALUES': GUARD_ACTION_VALUES,
            '_SERVICE_RUNTIME_CHOICES': _SERVICE_RUNTIME_CHOICES,
            '_guard_http_url': _guard_http_url,
            'cloud_workspace_id': cloud_workspace_id,
            'int': int,
        },
        helpers={
            '_add_cloud_review_connect_consent': _add_cloud_review_connect_consent,
            '_add_daemon_recover_parser': _add_daemon_recover_parser,
            '_add_guard_common_args': _add_guard_common_args,
            'configure_codebases_parser': configure_codebases_parser,
            'configure_inventory_list_parser': configure_inventory_list_parser,
        },
    )

__all__ = [
    "_configure_guard_cloud_parsers",
]

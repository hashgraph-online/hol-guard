"""Guard CLI parser policy and settings groups."""

# fmt: off
# ruff: noqa: F403, F405, I001

from __future__ import annotations

import argparse

from ...argparse_utils import FriendlyArgumentParser
from ..config_constants import VALID_GUARD_ACTIONS, VALID_SECURITY_LEVELS
from .approval_pulse_parser import add_approval_pulse_parser
from .commands_parser_constants import _guard_risk_action_key
from .commands_parser_helpers import *

def _add_policy_format_args(parser: argparse.ArgumentParser) -> None:
    _add_guard_common_args(parser)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")


def _reliability_days(value: str) -> int:
    """``--days`` for ``doctor reliability``: a whole number of days from 1 to 90."""

    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid day count: {value!r}") from None
    if not 1 <= days <= 90:
        raise argparse.ArgumentTypeError("--days must be between 1 and 90")
    return days


def _configure_guard_policy_parsers(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    from .command_grammar import configure_grammar

    configure_grammar(
        "policy",
        guard_subparsers,
        symbols={
            'FriendlyArgumentParser': FriendlyArgumentParser,
            'VALID_GUARD_ACTIONS': VALID_GUARD_ACTIONS,
            'VALID_SECURITY_LEVELS': VALID_SECURITY_LEVELS,
            '_guard_risk_action_key': _guard_risk_action_key,
            '_reliability_days': _reliability_days,
            'int': int,
        },
        helpers={
            '_add_guard_common_args': _add_guard_common_args,
            '_add_policy_format_args': _add_policy_format_args,
            'add_approval_pulse_parser': add_approval_pulse_parser,
        },
    )

__all__ = [
    "_configure_guard_policy_parsers",
]

"""Guard CLI parser shared helper functions."""

# fmt: off
# ruff: noqa: I001

from __future__ import annotations

import argparse
import json
import urllib.parse
from pathlib import Path

from ..aibom_models import AibomCliOptions

def _add_guard_common_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument("--home", default=default)
    parser.add_argument("--guard-home", default=default)
    parser.add_argument("--workspace", default=default)


def _add_projected_command(
    groups: argparse._SubParsersAction[argparse.ArgumentParser], schema: str
) -> None:
    """Register a native command without loading its runtime or starting a process."""
    path = Path(__file__).parent.parent / "contracts" / f"{schema}.json"
    try:
        contract = json.loads(path.read_text(encoding="utf-8"))
        if contract["schema"] != schema:
            return
        spec = contract["cli"]["parser"]
        keys = ("name", "help", "dest", "command", "description", "output")
        if not all(isinstance(spec[key], str) and spec[key] for key in keys):
            return
        flags = spec["flags"]
        if not isinstance(flags, list) or not all(
            isinstance(row, list) and len(row) == 2 and all(isinstance(item, str) for item in row) for row in flags
        ):
            return
        options = [row[0] for row in flags] + [spec["output"]]
        reserved = {"--home", "--guard-home", "--workspace", "--help"}
        if len(set(options)) != len(options) or any(
            not option.startswith("--") or option in reserved for option in options
        ):
            return
    except (OSError, ValueError, KeyError, TypeError):
        # A damaged package must still be able to parse repair commands.
        return
    group = groups.add_parser(spec["name"], help=spec["help"])
    commands = group.add_subparsers(dest=spec["dest"], required=True)
    parser = commands.add_parser(spec["command"], help=spec["description"])
    for option, description in flags:
        parser.add_argument(option, action="store_true", help=description)
    _add_guard_common_args(parser)
    parser.add_argument(spec["output"], action="store_true")


def _add_daemon_recover_parser(
    daemon_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    parser = daemon_subparsers.add_parser("recover", help=argparse.SUPPRESS)
    _add_guard_common_args(parser)
    parser.add_argument(
        "failure_kind",
        choices=("authenticated-control-plane-failure", "overload", "transport-failure"),
    )


def _add_aibom_cli_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--include-symlinks",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include symlink source-of-truth metadata in AIBOM output (default: enabled).",
    )
    parser.add_argument(
        "--follow-unsafe-symlinks",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Follow symlink targets outside safe roots (default: disabled).",
    )


def _aibom_cli_options_from_args(args: argparse.Namespace) -> AibomCliOptions:
    return AibomCliOptions(
        include_symlinks=bool(getattr(args, "include_symlinks", True)),
        follow_unsafe_symlinks=bool(getattr(args, "follow_unsafe_symlinks", False)),
    )


def _add_guard_cisco_mode_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--cisco-mode",
        choices=("auto", "on", "off"),
        default="auto",
        help="Control optional Cisco scanner evidence for local consumer-mode artifact scans.",
    )
def _guard_http_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise argparse.ArgumentTypeError("Guard URLs must be absolute http(s) URLs.")
    return value

__all__ = [
    "_add_aibom_cli_args",
    "_add_daemon_recover_parser",
    "_add_guard_cisco_mode_arg",
    "_add_guard_common_args",
    "_aibom_cli_options_from_args",
    "_guard_http_url",
]

"""Guard CLI parser construction helpers."""

# fmt: off
# ruff: noqa: I001

from __future__ import annotations



import argparse

from ...argparse_utils import FriendlyArgumentParser
from .commands_parser_constants import _GUARD_HELP_GROUPS
from .commands_parser_cloud import _configure_guard_cloud_parsers
from .commands_parser_cloud_actions import configure_guard_cloud_actions_parser
from .browser_command import configure_guard_browser_parser
from .integrations_command import configure_guard_integrations_parser
from .secrets_command import configure_guard_secrets_parser
from .commands_parser_cloud_review import configure_guard_cloud_review_parser
from .commands_parser_desktop import _configure_guard_desktop_parser
from .commands_parser_hooks import configure_guard_hooks_parser
from .commands_repair import configure_guard_repair_parser
from .commands_parser_helpers import (
    _add_aibom_cli_args,
    _add_guard_cisco_mode_arg,
    _add_guard_common_args,
    _aibom_cli_options_from_args,
    _guard_http_url,
)
from .commands_parser_local import _configure_guard_local_parsers
from .commands_parser_mdm import _configure_guard_mdm_parsers
from .commands_parser_policy import _configure_guard_policy_parsers
from .commands_parser_risk_report import configure_guard_risk_report_parser
from .extension_builder_commands import configure_extension_builder_parser


def add_guard_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser]
    | argparse._SubParsersAction[FriendlyArgumentParser],
) -> None:
    guard_parser = subparsers.add_parser(
        "guard",
        help="Guard commands",
        description=_GUARD_HELP_GROUPS,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _configure_guard_parser(guard_parser)


def add_guard_root_parser(parser: argparse.ArgumentParser) -> None:
    parser.description = _GUARD_HELP_GROUPS
    if parser.formatter_class == argparse.HelpFormatter:
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
    _configure_guard_parser(parser)


def _configure_guard_parser(guard_parser: argparse.ArgumentParser) -> None:
    "Attach Guard subcommands to a parser."
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser] = guard_parser.add_subparsers(
        dest="guard_command",
        required=True,
        parser_class=FriendlyArgumentParser,
        metavar=(
            "{start,status,risk-report,dashboard,init,apps,bootstrap,detect,install,update,uninstall,hooks,repair,package-shims,run,protect,preflight,scan,diff,"
            "test-eval,command,browser,extensions,verified-read,contained-write,mdm,"
            "receipts,inventory,abom,aibom,approvals,explain,allow,deny,policies,trust,exceptions,advisories,events,doctor,connect,"
            "remote-pair,disconnect,"
            "login,sync,device,commands,cloud-review,context,bridge,mcp,integrations,secrets}"
        ),
    )
    _configure_guard_local_parsers(guard_subparsers)
    configure_guard_hooks_parser(guard_subparsers)
    configure_guard_repair_parser(guard_subparsers)
    configure_extension_builder_parser(guard_subparsers)
    configure_guard_risk_report_parser(guard_subparsers)
    _configure_guard_desktop_parser(guard_subparsers)
    _configure_guard_mdm_parsers(guard_subparsers)
    _configure_guard_policy_parsers(guard_subparsers)
    _configure_guard_cloud_parsers(guard_subparsers)
    configure_guard_cloud_review_parser(guard_subparsers)
    configure_guard_browser_parser(guard_subparsers)
    configure_guard_integrations_parser(guard_subparsers)
    configure_guard_secrets_parser(guard_subparsers)
    configure_guard_cloud_actions_parser(guard_subparsers)
    from .runtime_forward import configure_forward

    configure_forward(
        guard_subparsers,
        "context",
        "Inspect and control optional local context assistance",
        aliases=("ctx",),
    )
    configure_forward(
        guard_subparsers,
        "metrics",
        "Report how often Guard interrupts tool calls, read-only, aggregate counts only",
        needs_resident=False,
        value_flags=("--days", "--until", "--db", "--exclude-harness"),
        switch_flags=("--snapshot", "--from-snapshots"),
        schema="guard-friction-metrics.v1",
    )
    configure_forward(
        guard_subparsers,
        "sandbox",
        "Run commands Guard cannot prove safe in the workspace sandbox instead of asking",
        needs_resident=False,
        value_flags=("--harness",),
        schema="guard-contained-entry-cli.v1",
    )
    configure_forward(
        guard_subparsers,
        "undo",
        "List and restore the changes sandboxed commands made in the workspace",
        needs_resident=False,
        value_flags=("--call", "--session", "--path"),
        schema="guard-undo-cli.v1",
    )
    configure_forward(
        guard_subparsers,
        "effects",
        "Show what sandboxed sessions reached outside the sandbox, and check the record",
        needs_resident=False,
        value_flags=("--session",),
        schema="guard-effects-cli.v1",
    )

__all__ = [
    "_add_aibom_cli_args",
    "_add_guard_cisco_mode_arg",
    "_add_guard_common_args",
    "_aibom_cli_options_from_args",
    "_configure_guard_parser",
    "_guard_http_url",
    "add_guard_parser",
    "add_guard_root_parser",
]

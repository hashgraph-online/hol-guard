"""Argument parsers for the scanner and Guard entry points."""

from __future__ import annotations

import argparse

from .argparse_utils import FriendlyArgumentParser
from .cli_ui import build_cli_epilog, build_scan_help_epilog
from .version import __version__


def _guard_cli(name: str):
    # Deferred: importing the Guard CLI eagerly pulls the whole Guard command
    # surface through the package __init__, which short-lived invocations
    # must not pay for. Hook workers import their explicit hook modules before
    # serving requests, preserving readiness semantics without package eagerness.
    from .guard import cli as guard_cli_module

    return getattr(guard_cli_module, name)


def _list_supported_ecosystems() -> list[str]:
    from .ecosystems.registry import list_supported_ecosystems

    return list(list_supported_ecosystems())


def _add_common_policy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", choices=("default", "public-marketplace", "strict-security"))
    parser.add_argument("--config", help="Path to a scanner config file such as .plugin-scanner.toml")
    parser.add_argument("--baseline", help="Path to baseline suppression file")
    parser.add_argument("--strict", action="store_true", help="Fail if any finding is present")


def _build_parser(program_name: str, *, program_mode: str) -> argparse.ArgumentParser:
    if program_mode in {"guard", "hol-guard"}:
        parser = FriendlyArgumentParser(
            prog=program_name,
            description="Protect local harnesses before tools run.",
            epilog=build_cli_epilog(
                f"{program_name} scanner" if program_mode == "hol-guard" else program_name, include_guard=False
            ),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
        _guard_cli("add_guard_root_parser")(parser)
        return parser

    description = "Scan plugin ecosystems for CI and publish readiness."
    if program_mode == "combined":
        description = "Run HOL Guard locally or scan plugin ecosystems for CI and publish readiness."

    parser = FriendlyArgumentParser(
        prog=program_name,
        description=description,
        epilog=build_cli_epilog(program_name, include_guard=program_mode == "combined"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-ecosystems", action="store_true", help="List supported plugin ecosystems and exit")
    subparsers = parser.add_subparsers(dest="command", parser_class=FriendlyArgumentParser)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run full weighted scan",
        epilog=build_scan_help_epilog(program_name),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_parser.add_argument("plugin_dir")
    scan_parser.add_argument("--json", action="store_true")
    scan_parser.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    scan_parser.add_argument("--output", "-o")
    scan_parser.add_argument("--source-revision", help="Immutable source revision for the evidence record")
    scan_parser.add_argument("--release-version", help="Release version for the evidence record")
    scan_parser.add_argument("--package-digest", help="Package digest for the evidence record")
    scan_parser.add_argument(
        "--evidence-max-age-hours",
        action="append",
        metavar="KIND=HOURS",
        help="Set a shorter JSON evidence lifetime for static, behavior, or remote evidence. Repeat for each kind.",
    )
    scan_parser.add_argument(
        "--diff-base",
        help=(
            "Compare this scan with a report created by scan --format json. "
            "Use --format json on the current scan to include the comparison."
        ),
    )
    scan_parser.add_argument(
        "--behavior",
        action="store_true",
        help="Include bounded MCP stdio discovery probes in the JSON evidence and gate.",
    )
    _add_common_policy_args(scan_parser)
    scan_parser.add_argument("--min-score", type=int, default=0)
    scan_parser.add_argument(
        "--fail-on-severity",
        choices=("none", "critical", "high", "medium", "low", "info"),
        default="none",
    )
    scan_parser.add_argument(
        "--cisco-skill-scan",
        choices=("auto", "on", "off"),
        default="auto",
        help="Use the optional hol-guard[cisco] extra to scan skills.",
    )
    scan_parser.add_argument(
        "--cisco-mcp-scan",
        choices=("auto", "on", "off"),
        default="auto",
        help="Run Cisco MCP static analysis. In a source checkout, use the cisco-mcp dependency group "
        "on Python 3.11.4 or later.",
    )
    scan_parser.add_argument("--cisco-policy", choices=("permissive", "balanced", "strict"), default="balanced")
    scan_parser.add_argument(
        "--ecosystem",
        choices=("auto", *_list_supported_ecosystems(), "dsh", "deepseek_harness"),
        default="auto",
        help="Target one ecosystem explicitly or auto-detect all supported ecosystems.",
    )

    lint_parser = subparsers.add_parser("lint", help="Run rule-level lint evaluation")
    lint_parser.add_argument("plugin_dir", nargs="?", default=".")
    _add_common_policy_args(lint_parser)
    lint_parser.add_argument("--diff-base", help=argparse.SUPPRESS)
    lint_parser.add_argument("--format", choices=("text", "json"), default="text")
    lint_parser.add_argument("--list-rules", action="store_true")
    lint_parser.add_argument("--explain")
    lint_parser.add_argument("--fix", action="store_true")

    verify_parser = subparsers.add_parser("verify", help="Run runtime verification checks")
    verify_parser.add_argument("plugin_dir", nargs="?", default=".")
    verify_parser.add_argument("--online", action="store_true")
    verify_parser.add_argument(
        "--mcp-discovery",
        nargs=2,
        metavar=("URL", "VERSION"),
        help="Authorize anonymous discovery POSTs to one exact .mcp.json HTTPS URL "
        "(2026-07-28, 2025-11-25, 2025-06-18 or 2025-03-26).",
    )
    verify_parser.add_argument(
        "--behavior",
        action="store_true",
        help="Run bounded MCP stdio discovery probes with credentials removed and network access denied.",
    )
    verify_parser.add_argument(
        "--mcp-skill",
        nargs=2,
        metavar=("SERVER", "URI"),
        help="Verify one skill's files through the named local stdio server in .mcp.json.",
    )
    verify_parser.add_argument(
        "--expect-skill-sha256",
        metavar="DIGEST",
        help="Compare --mcp-skill with skillManifestSha256 from a trusted JSON verification report.",
    )
    verify_parser.add_argument(
        "--expect-skill-origin-sha256",
        metavar="DIGEST",
        help="Check skillSnapshot.originSha256 against the server command and skill address before launch.",
    )
    verify_parser.add_argument("--format", choices=("text", "json"), default="text")

    layout = subparsers.add_parser("verify-hosted-plugin", help="Check an Agents API plugin ZIP without extracting it")
    layout.add_argument("archive", help="Local ZIP containing one plugin folder")
    layout.add_argument("--metadata", help="Local JSON with the upload request's name and description")

    release_parser = subparsers.add_parser("verify-release", help="Verify a release artifact's GitHub build provenance")
    release_parser.add_argument("artifact", help="Path to the downloaded release artifact")
    release_parser.add_argument("--bundle", required=True, help="Path to the GitHub attestation bundle")
    release_parser.add_argument("--repository", required=True, help="Expected GitHub owner/repository")
    release_parser.add_argument("--repository-id", required=True, help="Expected numeric GitHub repository ID")
    release_parser.add_argument("--source-revision", required=True, help="Expected full source commit SHA")
    release_parser.add_argument("--source-ref", required=True, help="Expected full release tag ref (refs/tags/...)")
    release_parser.add_argument("--workflow", required=True, help="Expected .github/workflows/*.yml path")
    release_parser.add_argument("--format", choices=("text", "json"), default="text")
    history = release_parser.add_argument_group("Compare two immutable GitHub releases online")
    history.add_argument("--previous-artifact", help="Earlier downloaded artifact of the same kind")
    history.add_argument("--previous-bundle", help="Earlier GitHub attestation bundle")
    history.add_argument("--previous-source-ref", help="Earlier stable tag ref")
    history.add_argument("--previous-source-revision", help="Earlier full source commit SHA")
    history.add_argument("--previous-source-tree", help="Earlier complete Git export for static comparison")
    history.add_argument("--previous-commit-object", help="Raw earlier Git commit body")
    history.add_argument("--source-tree", help="Current complete Git export for static comparison")
    history.add_argument("--commit-object", help="Raw current Git commit body")

    submit_parser = subparsers.add_parser("submit", help="Emit artifact after scan+verify+policy pass")
    submit_parser.add_argument("plugin_dir", nargs="?", default=".")
    submit_parser.add_argument("--profile", choices=("default", "public-marketplace", "strict-security"))
    submit_parser.add_argument("--config")
    submit_parser.add_argument("--baseline")
    submit_parser.add_argument("--attest", required=True)
    submit_parser.add_argument("--online", action="store_true")
    submit_parser.add_argument(
        "--behavior",
        action="store_true",
        help="Include bounded MCP stdio discovery probes in the release verification evidence.",
    )
    submit_parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Override the minimum score gate. Defaults to the selected policy profile minimum.",
    )

    doctor_parser = subparsers.add_parser("doctor", help="Emit component diagnostics")
    doctor_parser.add_argument("plugin_dir", nargs="?", default=".")
    doctor_parser.add_argument(
        "--component",
        choices=("all", "manifest", "marketplace", "mcp", "skills", "apps", "assets"),
        default="all",
    )
    doctor_parser.add_argument("--bundle")
    init_ci = subparsers.add_parser("init-ci", help="Set up the Plugin Scanner workflow for GitHub Actions")
    init_ci.add_argument("repository_dir", nargs="?", default=".", help="Repository root (default: current directory)")
    init_ci.add_argument("--stdout", action="store_true", help="Print the workflow without writing files")
    if program_mode == "combined":
        _guard_cli("add_guard_parser")(subparsers)

    return parser

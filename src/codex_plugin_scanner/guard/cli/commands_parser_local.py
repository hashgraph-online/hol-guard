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
    pytest_contained_parser = guard_subparsers.add_parser("pytest-contained", help=argparse.SUPPRESS)
    pytest_contained_parser.add_argument("--workspace", default=None)
    pytest_contained_parser.add_argument("--cwd")
    pytest_contained_parser.add_argument("--timeout-seconds", type=int, default=30 * 60)
    pytest_contained_parser.add_argument("--read-only-workspace", action="store_true")
    pytest_contained_parser.add_argument("pytest_command", nargs=argparse.REMAINDER)

    contained_hook_parser = guard_subparsers.add_parser("execute-contained-test", help=argparse.SUPPRESS)
    _add_guard_common_args(contained_hook_parser)
    contained_hook_parser.add_argument(
        "--harness",
        choices=("omp", "pi", "zcode", "claude-code", "codex", "cursor"),
        default="omp",
    )
    contained_hook_parser.add_argument("--request-file", required=True)
    contained_hook_parser.add_argument("--request-sha256", required=True)
    contained_hook_parser.add_argument("--timeout-seconds", type=int, default=30 * 60)

    bound_bash_parser = guard_subparsers.add_parser("execute-bound-bash", help=argparse.SUPPRESS)
    _add_guard_common_args(bound_bash_parser)
    bound_bash_parser.add_argument("--harness", choices=("omp", "pi"), required=True)
    bound_bash_parser.add_argument("--request-file", required=True)
    bound_bash_parser.add_argument("--request-sha256", required=True)
    bound_bash_parser.add_argument("--operation-id", required=True)
    bound_bash_parser.add_argument("--host-owner-pid", type=int)
    bound_bash_parser.add_argument("--tool-call-id")
    bound_bash_parser.add_argument("--timeout-seconds", type=int, default=120)

    ack_bash_parser = guard_subparsers.add_parser("ack-bound-bash", help=argparse.SUPPRESS)
    _add_guard_common_args(ack_bash_parser)
    ack_bash_parser.add_argument("--harness", choices=("omp", "pi"), required=True)
    ack_bash_parser.add_argument("--operation-id", required=True)
    ack_bash_parser.add_argument("--tool-call-id", required=True)
    ack_bash_parser.add_argument("--exit-code", type=int, required=True)

    start_parser = guard_subparsers.add_parser("start", help="Show the first Guard steps for a local harness")
    _add_guard_common_args(start_parser)
    start_parser.add_argument("--json", action="store_true")

    status_parser = guard_subparsers.add_parser("status", help="Show current Guard protection status")
    _add_guard_common_args(status_parser)
    status_parser.add_argument("--json", action="store_true")

    network_parser = guard_subparsers.add_parser(
        "network",
        help="Inspect local network protection capabilities",
    )
    _add_guard_common_args(network_parser)
    network_parser.add_argument("--json", action="store_true")
    network_subparsers = network_parser.add_subparsers(
        dest="network_command",
        parser_class=FriendlyArgumentParser,
    )
    network_status_parser = network_subparsers.add_parser(
        "status",
        help="Show verified network mediation backends and grades",
    )
    _add_guard_common_args(network_status_parser, suppress_defaults=True)
    network_status_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    network_sync_parser = network_subparsers.add_parser(
        "sync",
        help="Fetch the workspace's signed network rules and known-bad URL indicators",
    )
    _add_guard_common_args(network_sync_parser, suppress_defaults=True)
    network_sync_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    network_check_parser = network_subparsers.add_parser(
        "check",
        help="Show what the saved network rules and known-bad URL indicators decide for a URL",
    )
    network_check_parser.add_argument("url", help="URL to check, for example https://example.com/path")
    _add_guard_common_args(network_check_parser, suppress_defaults=True)
    network_check_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    from .runtime_posture_command import configure_runtime_parser

    configure_runtime_parser(guard_subparsers)

    dashboard_parser = guard_subparsers.add_parser(
        "dashboard",
        help="Open the local Guard dashboard in your browser",
    )
    _add_guard_common_args(dashboard_parser)
    dashboard_parser.add_argument("--json", action="store_true")

    init_parser = guard_subparsers.add_parser(
        "init",
        help="Run first-run setup: protect detected apps, connect Cloud, and enable desktop notifications",
    )
    _add_guard_common_args(init_parser)
    init_parser.add_argument("--skip-apps", action="store_true", help="Do not install Guard into detected harnesses")
    init_parser.add_argument("--skip-cloud", action="store_true", help="Do not open Guard Cloud pairing")
    init_parser.add_argument(
        "--skip-notifications",
        action="store_true",
        help="Do not initialize desktop notifications",
    )
    init_parser.add_argument(
        "--yes",
        action="store_true",
        help="Approve every init step without prompting. Intended for automation and docs verification.",
    )
    init_parser.add_argument("--sync-url", default=DEFAULT_GUARD_SYNC_URL, type=_guard_http_url)
    init_parser.add_argument("--connect-url", default=DEFAULT_GUARD_CONNECT_URL, type=_guard_http_url)
    init_parser.add_argument("--wait-timeout-seconds", type=int, default=0)
    init_parser.add_argument("--json", action="store_true")

    apps_parser = guard_subparsers.add_parser("apps", help="Connect, test, repair, or disconnect protected apps")
    _add_guard_common_args(apps_parser)
    apps_parser.add_argument("--json", action="store_true")
    apps_subparsers = apps_parser.add_subparsers(dest="apps_command", parser_class=FriendlyArgumentParser)
    for app_command, help_text in (
        ("connect", "Connect an app to local Guard protection"),
        ("test", "Run a safe local Guard protection check"),
        ("repair", "Repair Guard-managed app config"),
        ("disconnect", "Remove Guard-managed app config"),
    ):
        app_parser = apps_subparsers.add_parser(app_command, help=help_text)
        app_parser.add_argument("harness")
        _add_guard_common_args(app_parser, suppress_defaults=True)
        app_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        app_parser.add_argument("--surface", choices=("editor", "cli", "auto", "hooks", "plugin", "all"))
        if app_command in {"connect", "repair"}:
            app_parser.add_argument("--dry-run", action="store_true")
        if app_command == "repair":
            app_parser.add_argument("--restore-authority", action="store_true",
                                   help="Restore missing signed Codex hook authority with exact local approval")
            app_parser.add_argument("--authority-request",
                                   help="Private plan file; --dry-run creates it in an existing private directory")
            app_parser.add_argument("--authority-request-sha256",
                                   help="Exact reviewed request digest required when applying a captured plan")
            app_parser.add_argument("--authority-deadline-epoch", type=float,
                                   help="Controlling process deadline for explicit authority repair")
            app_parser.add_argument("--authority-verification-workspace",
                                   help="Native verification workspace; retains signed installation context")
        if app_command == "disconnect":
            app_parser.add_argument("--confirm")

    admin_parser = guard_subparsers.add_parser("admin", help=argparse.SUPPRESS)
    _add_guard_common_args(admin_parser)
    admin_parser.add_argument("--json", action="store_true")

    bootstrap_parser = guard_subparsers.add_parser(
        "bootstrap",
        help="Detect a harness, start the approval center, and install Guard for the best local target",
    )
    bootstrap_parser.add_argument("harness", nargs="?")
    _add_guard_common_args(bootstrap_parser)
    bootstrap_parser.add_argument("--skip-install", action="store_true")
    bootstrap_parser.add_argument("--alias-name", default=DEFAULT_ALIAS_NAME)
    bootstrap_parser.add_argument("--write-shell-alias", action="store_true")
    bootstrap_parser.add_argument("--json", action="store_true")

    detect_parser = guard_subparsers.add_parser("detect", help="Discover supported harnesses and local artifacts")
    detect_parser.add_argument("harness", nargs="?")
    _add_guard_common_args(detect_parser)
    detect_parser.add_argument("--json", action="store_true")

    install_parser = guard_subparsers.add_parser("install", help="Enable Guard management for one or more harnesses")
    install_parser.add_argument("harness", nargs="*", help="One or more harness names to manage together")
    install_parser.add_argument("--all", action="store_true")
    install_parser.add_argument("--dry-run", action="store_true")
    _add_guard_common_args(install_parser)
    install_parser.add_argument("--json", action="store_true")

    update_parser = guard_subparsers.add_parser(
        "update",
        help="Update the installed hol-guard package in the current environment",
    )
    _add_guard_common_args(update_parser)
    update_parser.add_argument("--dry-run", action="store_true")
    update_parser.add_argument(
        "--alpha",
        action="store_true",
        help="Update to the newest alpha release on PyPI (may cross major versions)",
    )
    update_parser.add_argument(
        "--wheel",
        help="Install a local HOL Guard wheel file, or the newest matching hol_guard-*.whl from a directory",
    )
    update_parser.add_argument("--force-pypi-reinstall", action="store_true", help=argparse.SUPPRESS)
    update_parser.add_argument("--json", action="store_true")

    uninstall_parser = guard_subparsers.add_parser(
        "uninstall",
        help="Disable Guard management or remove hol-guard entirely",
    )
    uninstall_parser.add_argument("harness", nargs="?")
    uninstall_parser.add_argument("--all", action="store_true")
    uninstall_parser.add_argument(
        "--self",
        dest="self_uninstall",
        action="store_true",
        help="Remove the installed hol-guard package and local Guard state",
    )
    uninstall_parser.add_argument("--dry-run", action="store_true")
    _add_guard_common_args(uninstall_parser)
    uninstall_parser.add_argument("--json", action="store_true")

    package_shims_parser = guard_subparsers.add_parser(
        "package-shims",
        help="Install, repair, inspect, test, or remove package-manager PATH shims routed through Guard protect",
    )
    package_shims_parser.add_argument(
        "package_shims_command",
        nargs="?",
        choices=("install", "repair", "status", "test", "uninstall"),
        default="status",
    )
    package_shims_parser.add_argument(
        "--manager",
        action="append",
        dest="package_shim_managers",
        default=[],
    )
    package_shims_parser.add_argument("--approval-password")
    package_shims_parser.add_argument("--approval-totp")
    _add_guard_common_args(package_shims_parser)
    package_shims_parser.add_argument("--json", action="store_true")

    _configure_run_parsers(guard_subparsers)

    protect_parser = guard_subparsers.add_parser(
        "protect",
        help="Wrap an install or harness registration command and stop risky artifacts before they land",
    )
    _add_guard_common_args(protect_parser)
    protect_parser.add_argument("--dry-run", action="store_true")
    protect_parser.add_argument("--unsafe-raw-output", action="store_true")
    protect_parser.add_argument("--json", action="store_true")
    protect_parser.add_argument("--package-shim-ui", action="store_true", help=argparse.SUPPRESS)
    protect_parser.add_argument("protect_command", nargs=argparse.REMAINDER)

    verified_read_parser = guard_subparsers.add_parser(
        "verified-read",
        help="Run a bounded workspace or public GitHub read entirely inside Guard",
    )
    verified_read_subparsers = verified_read_parser.add_subparsers(
        dest="verified_read_command",
        required=True,
        metavar="{local,github-pr}",
    )
    local_read_parser = verified_read_subparsers.add_parser("local", help="Run a bounded local read")
    local_read_parser.add_argument("--json", action="store_true")
    local_read_parser.add_argument("read_argv", nargs=argparse.REMAINDER)
    github_read_parser = verified_read_subparsers.add_parser("github-pr", help="Read one public pull request")
    github_read_parser.add_argument("owner")
    github_read_parser.add_argument("repository")
    github_read_parser.add_argument("number", type=int)
    github_read_parser.add_argument(
        "--field",
        action="append",
        choices=("mergeable", "number", "state"),
        default=None,
    )
    github_read_parser.add_argument("--json", action="store_true")

    contained_write_parser = guard_subparsers.add_parser(
        "contained-write",
        help="Run one bounded workspace write through Guard-owned containment",
    )
    _add_guard_common_args(contained_write_parser)
    contained_write_subparsers = contained_write_parser.add_subparsers(
        dest="contained_write_command",
        required=True,
        metavar="{patch-check,patch-apply,format,copy}",
    )
    patch_check_parser = contained_write_subparsers.add_parser("patch-check")
    patch_check_parser.add_argument("source")
    patch_check_parser.add_argument("--json", action="store_true")
    patch_apply_parser = contained_write_subparsers.add_parser("patch-apply")
    patch_apply_parser.add_argument("source")
    patch_apply_parser.add_argument("target")
    patch_apply_parser.add_argument("--json", action="store_true")
    format_parser = contained_write_subparsers.add_parser("format")
    format_parser.add_argument("source")
    format_parser.add_argument("target", nargs="?", default=None)
    format_parser.add_argument("--json", action="store_true")
    copy_parser = contained_write_subparsers.add_parser("copy")
    copy_parser.add_argument("source")
    copy_parser.add_argument("target")
    copy_parser.add_argument("--json", action="store_true")

    command_parser = guard_subparsers.add_parser(
        "command",
        help="Inspect commands and built-in command safety extensions without executing anything",
    )
    _add_guard_common_args(command_parser)
    command_subparsers = command_parser.add_subparsers(dest="command_command", required=True, metavar="COMMAND")
    for command_name in ("test", "explain"):
        inspect_parser = command_subparsers.add_parser(
            command_name,
            help=f"{command_name.title()} how Guard classifies one shell command",
        )
        inspect_parser.add_argument(
            "command_text",
            help="Exact shell command to inspect; quote to preserve shell syntax",
        )
        inspect_parser.add_argument("--json", action="store_true")
        if command_name == "explain":
            inspect_parser.add_argument(
                "--cloud", action="store_true", help="Explain a cloud action call; the argument is the action ID"
            )
            inspect_parser.add_argument("--arguments", help="Example call arguments as a JSON object (--cloud)")
            inspect_parser.add_argument("--pack", help="Cloud action pack file; default: shipped packs (--cloud)")
    extensions_parser = command_subparsers.add_parser(
        "extensions",
        help="List or inspect the command safety extensions this device has, delivered ones included",
    )
    extensions_parser.add_argument("extension_id", nargs="?")
    extensions_parser.add_argument("--json", action="store_true")
    setup_parser = command_subparsers.add_parser(
        "setup",
        help="Detect command ecosystems and preview recommended protection",
    )
    setup_parser.add_argument("--detect", action="store_true", required=True)
    # Do not overwrite a value supplied to the parent command parser.
    setup_parser.add_argument("--workspace", default=argparse.SUPPRESS)
    setup_parser.add_argument("--json", action="store_true")
    controls_parser = command_subparsers.add_parser("controls", help="Inspect or change extension controls")
    controls_subparsers = controls_parser.add_subparsers(dest="controls_command", required=True)
    controls_subparsers.add_parser("status", help="Show authority status")
    configure_offline(controls_subparsers)
    controls_patterns = controls_subparsers.add_parser(
        "patterns", help="Search command patterns with their local state")
    controls_patterns.add_argument("query", nargs="?")
    controls_patterns.add_argument("--tool", help="Limit results to one extension ID")
    controls_patterns.add_argument("--json", action="store_true")
    controls_set = controls_subparsers.add_parser(
        "set",
        help="Set one command pattern to recommended, allow, or block",
    )
    controls_set.add_argument("permission_id")
    controls_set.add_argument(
        "--state",
        choices=("recommended", "allow", "block"),
        required=True,
    )
    controls_subparsers.add_parser("list", help="List catalog extensions")
    controls_show = controls_subparsers.add_parser("show", help="Show one catalog target")
    controls_show.add_argument("target_id")
    for action in ("preview", "apply"):
        mutation_parser = controls_subparsers.add_parser(action, help=f"{action.title()} a control")
        mutation_parser.add_argument("target_id")
        mutation_parser.add_argument(
            "--target-kind",
            choices=("extension", "permission"),
            default="extension",
        )
        mutation_parser.add_argument(
            "--state",
            choices=("enabled", "disabled"),
            required=True,
        )
    for action in ("global-preview", "global-apply"):
        global_parser = controls_subparsers.add_parser(action, help=f"{action.title()} lockdown")
        global_parser.add_argument(
            "--state",
            choices=("enabled", "disabled"),
            required=True,
        )
    enroll_parser = controls_subparsers.add_parser(
        "enroll",
        help="Enroll this local authority using direct terminal confirmation",
    )
    enroll_parser.add_argument("--actor", default="local-admin")
    controls_subparsers.add_parser(
        "recover-authority",
        help="Authenticate and recover interrupted local authority state",
    )
    controls_subparsers.add_parser(
        "acknowledge-degraded",
        help="Authenticate and acknowledge degraded local authority mode",
    )

    preflight_parser = guard_subparsers.add_parser(
        "preflight",
        help="Scan an artifact before you add it to a harness config or install path",
    )
    preflight_parser.add_argument("target", nargs="?", default=".")
    preflight_parser.add_argument("--harness")
    preflight_parser.add_argument("--enforce", action="store_true")
    preflight_parser.add_argument("--json", action="store_true")
    _add_guard_cisco_mode_arg(preflight_parser)

    scan_parser = guard_subparsers.add_parser("scan", help="Run a consumer-mode scan for a local artifact")
    scan_parser.add_argument("target", nargs="?", default=".")
    scan_parser.add_argument("--consumer-mode", action="store_true")
    scan_parser.add_argument("--source-revision", help="Verify this full Git commit ID against the scan target")
    scan_parser.add_argument("--commit-object", help="Raw Git commit body for --source-revision, outside the target")
    scan_parser.add_argument("--json", action="store_true")
    scan_parser.add_argument("--deep", action="store_true", help="Run first-class local Cisco scanner evidence.")
    _add_guard_common_args(scan_parser)
    _add_guard_cisco_mode_arg(scan_parser)

    diff_parser = guard_subparsers.add_parser("diff", help="Compare current harness artifacts to stored snapshots")
    diff_parser.add_argument("harness")
    _add_guard_common_args(diff_parser)
    diff_parser.add_argument("--json", action="store_true")

    test_eval_parser = guard_subparsers.add_parser(
        "test-eval",
        help="Evaluate a single artifact description against local policy without persisting (test-safe)",
    )
    _add_guard_common_args(test_eval_parser)
    test_eval_parser.add_argument("harness", help="Harness name (e.g. codex)")
    test_eval_parser.add_argument(
        "--input",
        dest="input_file",
        help="Path to JSON file with artifact description",
    )
    test_eval_parser.add_argument("--json", action="store_true")
    receipts_parser = guard_subparsers.add_parser("receipts", help="List local Guard receipts")
    _add_guard_common_args(receipts_parser)
    receipts_parser.add_argument("--json", action="store_true")

    history_parser = guard_subparsers.add_parser("history", help="Inspect Guard decision history")
    _add_guard_common_args(history_parser)
    history_sub = history_parser.add_subparsers(dest="history_command", metavar="COMMAND")
    history_explain_parser = history_sub.add_parser("explain", help="Show insight and evidence for a receipt ID")
    history_explain_parser.add_argument("receipt_id", help="Receipt ID to explain")
    history_explain_parser.add_argument(
        "--script",
        action="store_true",
        help="Show only inline script bodies (heredocs) recorded with the receipt",
    )
    history_explain_parser.add_argument("--json", action="store_true")

    inventory_parser = guard_subparsers.add_parser("inventory", help="List the local Guard artifact inventory")
    _add_guard_common_args(inventory_parser)
    inventory_parser.add_argument("--json", action="store_true")
    _add_aibom_cli_args(inventory_parser)
    inventory_parser.add_argument(
        "--sync",
        action="store_true",
        help="Report the full inventory to Guard Cloud on the next sync instead of only changes.",
    )

    abom_parser = guard_subparsers.add_parser("abom", help="Export a local Guard artifact bill of materials")
    _add_guard_common_args(abom_parser)
    abom_parser.add_argument("--json", action="store_true")
    abom_parser.add_argument("--format", choices=("markdown", "json"), default="markdown")

    aibom_parser = guard_subparsers.add_parser(
        "aibom",
        help="Inspect or export the local AIBOM with trust and source metadata",
    )
    _add_guard_common_args(aibom_parser)
    aibom_sub = aibom_parser.add_subparsers(dest="aibom_command", metavar="COMMAND")
    aibom_status_parser = aibom_sub.add_parser("status", help="Show local AIBOM status and trust coverage")
    _add_guard_common_args(aibom_status_parser)
    _add_aibom_cli_args(aibom_status_parser)
    aibom_status_parser.add_argument("--json", action="store_true")
    aibom_sync_parser = aibom_sub.add_parser("sync", help="Sync local AIBOM snapshots to Guard Cloud")
    _add_guard_common_args(aibom_sync_parser)
    _add_aibom_cli_args(aibom_sync_parser)
    aibom_sync_parser.add_argument("--json", action="store_true")
    aibom_export_parser = aibom_sub.add_parser("export", help="Export the local AIBOM")
    _add_guard_common_args(aibom_export_parser)
    _add_aibom_cli_args(aibom_export_parser)
    aibom_export_parser.add_argument("--json", action="store_true")
    aibom_export_parser.add_argument("--format", choices=("markdown", "json"), default="json")
    _add_aibom_cli_args(aibom_parser)
    aibom_parser.add_argument("--json", action="store_true")
    aibom_parser.add_argument("--format", choices=("markdown", "json"), default="json")

    add_approval_parser(guard_subparsers, _add_guard_common_args)

    explain_parser = guard_subparsers.add_parser(
        "explain",
        help=(
            "Show the latest evidence for a local artifact or local path with offline Cisco MCP evidence when available"
        ),
    )
    explain_parser.add_argument("target")
    _add_guard_common_args(explain_parser)
    explain_parser.add_argument("--json", action="store_true")
    _add_guard_cisco_mode_arg(explain_parser)

    for name, action in (("allow", "allow"), ("deny", "block")):
        policy_parser = guard_subparsers.add_parser(name, help=f"{name.title()} a harness artifact")
        policy_parser.add_argument("harness")
        policy_parser.add_argument("--artifact-id")
        policy_parser.add_argument(
            "--scope",
            choices=("global", "harness", "workspace", "artifact", "publisher"),
            default="harness",
        )
        policy_parser.add_argument("--reason")
        policy_parser.add_argument("--publisher")
        policy_parser.add_argument("--owner")
        policy_parser.add_argument("--expires-in-hours", type=float)
        _add_guard_common_args(policy_parser)
        policy_parser.add_argument("--json", action="store_true")
        policy_parser.set_defaults(policy_action=action)

__all__ = [
    "_configure_guard_local_parsers",
]

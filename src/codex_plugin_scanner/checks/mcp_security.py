"""Cisco MCP security checks."""

from __future__ import annotations

import stat
from dataclasses import dataclass
from pathlib import Path

from ..integrations.cisco_mcp_scanner import (
    CiscoMcpScanSummary,
    run_cisco_mcp_scan,
    unreadable_config_summary,
)
from ..models import CheckResult, ScanOptions
from .cisco_security_projection import cisco_checks, skipped_checks


@dataclass(frozen=True, slots=True)
class McpSecurityContext:
    """Resolved Cisco MCP scan context."""

    summary: CiscoMcpScanSummary | None
    skip_message: str | None = None
    target_present: bool = False


def _not_applicable_results(message: str) -> tuple[CheckResult, ...]:
    return skipped_checks("mcp", message)


def _availability_check(summary: CiscoMcpScanSummary, mode: str) -> CheckResult:
    return cisco_checks("mcp", summary, mode, native=False)[0]


def _findings_check(summary: CiscoMcpScanSummary) -> CheckResult:
    return cisco_checks("mcp", summary, "auto", native=False)[1]


def _analyzability_check(summary: CiscoMcpScanSummary) -> CheckResult:
    return cisco_checks("mcp", summary, "auto", native=False)[2]


def resolve_mcp_security_context(
    plugin_dir: Path,
    options: ScanOptions | None = None,
    config_path: Path | None = None,
) -> McpSecurityContext:
    """Resolve Cisco MCP security scan context for a plugin directory."""

    scan_options = options or ScanOptions()
    selected_config = config_path or plugin_dir / ".mcp.json"
    try:
        present = stat.S_ISREG(selected_config.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        present = False
    except OSError:
        if scan_options.cisco_mcp_scan != "off":
            return McpSecurityContext(summary=unreadable_config_summary(), target_present=True)
        # Let the scanner report the same disabled status as for a readable configuration.
        present = True
    if not present:
        if selected_config.suffix != ".py":
            return McpSecurityContext(summary=None, skip_message="No .mcp.json found.", target_present=False)
        # An entry detected before the scan disappeared. Preserve the disabled
        # summary below when the operator explicitly opted out of analysis.
        if scan_options.cisco_mcp_scan != "off":
            return McpSecurityContext(summary=unreadable_config_summary(), target_present=True)

    if selected_config == plugin_dir / ".mcp.json":
        summary = run_cisco_mcp_scan(plugin_dir, scan_options.cisco_mcp_scan)
    else:
        summary = run_cisco_mcp_scan(plugin_dir, scan_options.cisco_mcp_scan, config_path=selected_config)
    return McpSecurityContext(summary=summary, target_present=True)


def run_mcp_security_checks(
    plugin_dir: Path,
    options: ScanOptions | None = None,
    context: McpSecurityContext | None = None,
) -> tuple[CheckResult, ...]:
    """Run Cisco MCP checks for plugins that declare MCP configuration."""

    resolved_context = context or resolve_mcp_security_context(plugin_dir, options)
    if resolved_context.skip_message:
        return _not_applicable_results(resolved_context.skip_message)

    summary = resolved_context.summary
    if summary is None:
        return _not_applicable_results("Cisco MCP scan context unavailable.")

    scan_options = options or ScanOptions()
    return cisco_checks("mcp", summary, scan_options.cisco_mcp_scan)

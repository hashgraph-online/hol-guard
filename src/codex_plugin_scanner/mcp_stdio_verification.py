"""Bounded stdio discovery and protocol evidence for MCP servers."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .integrations.scanner_subprocess import run_bounded_scanner_process
from .mcp_skill_integrity import skill_origin
from .verification_case import RuntimeTrace, VerificationCase


def _resolve_mcp_stdio_command(plugin_dir: Path, server: object) -> tuple[list[str] | None, str | None]:
    if not isinstance(server, dict):
        return None, "MCP stdio server entry must be an object"
    raw_command = server.get("command")
    if not isinstance(raw_command, str) or not raw_command.strip():
        return None, "MCP stdio server command is missing"
    command_parts = [raw_command.strip()]
    raw_args = server.get("args", [])
    if not isinstance(raw_args, list) or not all(isinstance(value, str) for value in raw_args):
        return None, "MCP stdio server args must be a string array"
    configured_env = server.get("env")
    if configured_env:
        return (
            None,
            "MCP stdio behavior probes never pass configured environment variables",
        )
    executable = Path(command_parts[0])
    if not executable.is_absolute():
        resolved = shutil.which(command_parts[0])
        if resolved is None:
            return None, "MCP stdio executable was not found on PATH"
        executable = Path(resolved)
    try:
        resolved_executable = executable.resolve(strict=True)
    except (OSError, RuntimeError):
        return None, "MCP stdio executable could not be resolved"
    if not resolved_executable.is_file() or not os.access(resolved_executable, os.X_OK):
        return None, "MCP stdio executable must be an executable file"
    workspace = plugin_dir.resolve()
    launcher = executable.absolute()
    for candidate in (resolved_executable, launcher):
        try:
            candidate.relative_to(workspace)
        except ValueError:
            continue
        return None, "MCP stdio executable must be outside the plugin workspace"
    return [str(executable.absolute()), *command_parts[1:], *raw_args], None


def probe_mcp_stdio_server(
    plugin_dir: Path,
    name: str,
    server: object,
    *,
    skill_uri: str | None = None,
    expected_origin: str | None = None,
) -> tuple[list[VerificationCase], RuntimeTrace | None]:
    command, command_error = _resolve_mcp_stdio_command(plugin_dir, server)
    if command is None:
        return [
            VerificationCase(
                "mcp",
                f"stdio execution:{name}",
                False,
                command_error or "Unsafe MCP stdio command",
                "sandbox",
            )
        ], None
    origin = skill_origin(name, command, skill_uri) if skill_uri is not None else None
    if expected_origin is not None and origin != expected_origin.lower():
        return [
            VerificationCase(
                "mcp",
                "Skill origin",
                False,
                "Skill address or launch command changed. Server was not started.",
                "skill-origin-changed",
            )
        ], None
    launch_failure = VerificationCase(
        "mcp",
        f"stdio execution:{name}",
        False,
        "Bounded behavior probe could not start safely",
        "sandbox",
    )
    import time

    from .native_mcp_discovery_stdio import probe_selected
    from .native_mcp_discovery_transport import DiscoveryDeadlineExpiredError, DiscoveryUnavailableError, select

    try:
        selected_native = select(deadline=time.monotonic() + 20.0)
    except (DiscoveryDeadlineExpiredError, DiscoveryUnavailableError):
        return [launch_failure], None
    if selected_native is not None:
        return probe_selected(
            command, name, skill_uri, origin, selected_native, process_runner=run_bounded_scanner_process
        )
    return [launch_failure], None

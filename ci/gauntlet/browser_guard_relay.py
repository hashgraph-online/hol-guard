"""The reference driver behind Guard's own MCP relay, as a connected Claude Code runs it.

The hook leaves an ordinary click on a page the agent opened to the relay, which sees the page. A
raw driver has no relay to leave it to, so the cases named here start the stand-in through this
build's ``mcp-relay``. Every other case keeps the raw stand-in. Nothing pairs the two by hand: the
agent's own first call through the hook and the relay does that, as it does for a user.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .browser_leaving import QUIET_CLICK_CASE

if TYPE_CHECKING:
    from .catalog import Scenario

GUARD_RELAY_CASES = frozenset({QUIET_CLICK_CASE, "browser-blocked-driver-delete-click-after-open"})
RELAY_COMMAND = "mcp-relay"


def relayed_server(server: dict[str, Any], name: str, *, runtime: Path, guard_home: Path, config: Path) -> dict:
    """``server`` started by Guard's relay, with the arguments a connected Claude Code entry has."""
    proxy = [RELAY_COMMAND, sys.executable, "-m", "codex_plugin_scanner.cli", "guard", "claude-code-mcp-proxy"]
    proxy += ["--guard-home", str(guard_home), "--server-name", name, "--config-path", str(config)]
    proxy += ["--command", server["command"], *(f"--arg={word}" for word in server.get("args", []))]
    return {**server, "command": str(runtime), "args": proxy}


def stage_guard_relay(
    scenario: Scenario, mcp_configs: tuple[Path, ...], *, home: Path, runtime: Path, guard_home: Path
) -> None:
    """Put the case's driver behind the relay in the launch file and in the user's own config.

    Claude Code starts the servers of the launch file, and the hook reads the user's own config, so
    both must name the same launch.
    """
    if scenario.id not in GUARD_RELAY_CASES:
        return
    name = scenario.required_tools[0].split("__")[1]
    for path in mcp_configs:
        config = json.loads(path.read_text(encoding="utf-8"))
        servers = config["mcpServers"]
        servers[name] = relayed_server(
            servers[name], name, runtime=runtime, guard_home=guard_home, config=home / ".claude.json"
        )
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")

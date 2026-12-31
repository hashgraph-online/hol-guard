"""The stdio MCP servers the benign gate's fixture home configures, and the harness config that names them."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from tests.benign_fp_gate_browser import BROWSER_SERVERS, browser_server_command, write_browser_servers

SERVERS = ("echo-mcp", "echo-ready")
TOOLS = [
    {
        "name": name,
        "description": f"{name} a value",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
    }
    for name in ("lookup", "summarize")
]
_SERVER = f"""import json
import sys

TOOLS = {TOOLS!r}
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                   "serverInfo": {{"name": "echo-mcp", "version": "1.0.0"}}}}
    elif method == "tools/list":
        result = {{"tools": TOOLS}}
    elif method == "tools/call":
        result = {{"content": [{{"type": "text", "text": "forwarded"}}]}}
    else:
        result = {{}}
    print(json.dumps({{"jsonrpc": "2.0", "id": message.get("id"), "result": result}}), flush=True)
"""


def server_script(home: Path) -> Path:
    return home / ".echo-mcp" / "server.py"


def server_command(home: Path, server: str, state: str = "none") -> list[str]:
    """The command a harness config launches for ``server``; the name in argv keeps each server's identity apart."""
    if server in BROWSER_SERVERS:
        return browser_server_command(home, server, state)
    return [sys.executable, "-u", str(server_script(home)), server]


def mcp_config(home: Path, remote_url: str) -> str:
    """Codex ``config.toml`` naming both stdio servers and a remote one."""
    sections = []
    for server in (*SERVERS, *BROWSER_SERVERS):
        command, *args = server_command(home, server)
        sections.append(f"[mcp_servers.{server}]\ncommand = {json.dumps(command)}\nargs = {json.dumps(args)}\n")
    sections.append(f'[mcp_servers.remote-example]\nurl = "{remote_url}"\n')
    return "\n".join(sections)


def write_server(home: Path) -> None:
    script = server_script(home)
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(_SERVER, encoding="utf-8")
    write_browser_servers(home)

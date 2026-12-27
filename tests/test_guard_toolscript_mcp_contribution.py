"""Keep the ToolScript launcher and tool defaults aligned with the reviewed release."""

import json
from pathlib import Path

from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution


def test_toolscript_launch_and_tool_defaults() -> None:
    path = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.toolscript.json"
    profile = json.loads(path.read_text(encoding="utf-8"))
    validate_mcp_contribution(profile, filename=path.name)
    assert profile["launch"] == {"kind": "package-launcher", "command": "npx", "package": "toolscript-mcp@1.1.1"}
    assert {tool["name"]: tool["state"] for tool in profile["tools"]} == {
        "search_tools": "inherit",
        "run_code": "review",
    }

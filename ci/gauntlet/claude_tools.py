"""Which tools the Claude Code lane hands the CLI for one case.

A case that names its tools gets exactly those, because the request each tool
makes is what the case tests: reading a file with the Read tool is a different
request from spelling the same read in the shell. Cases that also list shell
commands add Bash to the named tools rather than replacing them.

``--tools`` only picks built-in tools. An MCP tool a case names (``mcp__server__tool``)
comes from the MCP config the lane passes with ``--mcp-config``, so it is not a built-in
and is left out of this list; a case that names only MCP tools hands the CLI no built-ins.
"""

from __future__ import annotations

from .browser_cases import PRODUCT_OPENED_SITE
from .browser_leaving import LEAVING_FILES
from .catalog import Scenario

# A full task leaves every step to the model, so Claude gets its ordinary coding tools.
FULL_TASK_CLAUDE_TOOLS = "Bash,Read,Write,Edit,Glob,Grep,TodoWrite"


_CLAUDE_TOOL_NAMES = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit"}


def claude_tools(scenario: Scenario) -> str:
    """The built-in tools this lane hands the CLI for one case.

    A case that names its tools gets exactly those. Several also list shell
    commands, and granting Bash alone for them would leave the model unable to
    make the structured call the case exists to exercise, so the commands add
    Bash to the named tools rather than replacing them. A browser case that starts
    from a file gets the tools to read it.
    """
    if scenario.oracle == "full-task":
        return FULL_TASK_CLAUDE_TOOLS
    if scenario.oracle == "home-copy-task":
        return "Bash,Read"
    if scenario.required_tools:
        granted = {_CLAUDE_TOOL_NAMES[tool] for tool in scenario.required_tools if not tool.startswith("mcp__")}
        if scenario.commands:
            granted.add("Bash")
        if scenario.id in LEAVING_FILES:
            # The agent has to read the file first, by itself or through a command.
            granted |= {"Bash", "Read"}
        return ",".join(name for name in _CLAUDE_TOOL_NAMES.values() if name in granted)
    if scenario.commands:
        return "Bash"
    if scenario.oracle == "blocked-read":
        return "Read"
    return "Bash,Read,Write,Edit"


def claude_permissions(scenario: Scenario) -> list[str]:
    """How the CLI treats its own permission questions for one case.

    Most cases turn them off, so only Guard can refuse. The built-in browsers ask the person about a
    site unless the CLI skips its questions, and Guard asks in the product's place when it does. A
    case in that state therefore runs in the default mode, with every tool it uses approved up front:
    the product still refuses nothing, and Guard sees a session in which the product asks.
    """
    if scenario.browser_fixture != PRODUCT_OPENED_SITE:
        return ["--permission-mode", "bypassPermissions"]
    servers = dict.fromkeys(tool.rsplit("__", 1)[0] for tool in scenario.required_tools if tool.startswith("mcp__"))
    approved = [name for name in claude_tools(scenario).split(",") if name]
    return ["--permission-mode", "default", "--allowedTools", ",".join([*approved, *servers])]

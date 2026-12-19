"""Bounded inventory for the operator's disposable MCP session."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable

from codex_plugin_scanner.mcp_stdio_protocol import (
    _MAX_CURSOR_LENGTH,
    _MAX_DISCOVERY_PAGES,
    _complete_list_result,
    _tool_inventory,
)
from codex_plugin_scanner.mcp_tool_schema import valid_tool_schemas


def check_validator() -> None:
    # Resolve dependencies before launching any server code.
    if not valid_tool_schemas([{"inputSchema": {"type": "object"}}]):
        raise RuntimeError("schema validator unavailable")


def _supports_challenge(tool: dict) -> bool:
    # Accept a narrow contract without evaluating guest patterns or fetching references.
    schema = tool["inputSchema"]
    properties = schema.get("properties")
    fields = {"path", "content"}
    return (
        tool.get("execution", {}).get("taskSupport", "forbidden") in ("optional", "forbidden")
        and not tool.get("annotations", {}).get("readOnlyHint")
        and not schema.keys() - {"type", "title", "description", "properties", "required", "additionalProperties"}
        and isinstance(properties, dict)
        and fields.issubset(properties)
        and set(schema.get("required", [])) <= fields
        and all(
            isinstance(properties[key], dict)
            and properties[key].get("type") == "string"
            and not properties[key].keys() - {"type", "title", "description"}
            for key in fields
        )
    )


def compare_tools(names: set[str], declared: object) -> str:
    if (
        not isinstance(declared, list)
        or not all(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) for name in declared)
        or len(set(declared)) != len(declared)
    ):
        return "unknown"
    return "matched" if names == set(declared) else "changed"


async def discover(
    list_page: Callable[[dict[str, object]], Awaitable[dict[str, object]]],
) -> tuple[set[str], str]:
    pages: dict[int, dict[str, object]] = {}
    tools = {}
    cursors: set[str] = set()
    params: dict[str, object] = {}
    for page in range(_MAX_DISCOVERY_PAGES):
        response: dict[str, object] = {"result": await list_page(params)}
        result = _complete_list_result(response, "tools", "2025-11-25")
        if result is None:
            raise ValueError("invalid tool list")
        pages[page] = response
        items = result["tools"]
        if not isinstance(items, list):
            raise ValueError("invalid tool list")
        for tool in items:
            name = tool["name"]
            if name in tools or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
                raise ValueError("ambiguous tool name")
            tools[name] = tool
        cursor = result.get("nextCursor")
        if cursor is None:
            break
        if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH or cursor in cursors:
            raise ValueError("invalid pagination")
        cursors.add(cursor)
        params = {"cursor": cursor}
    else:
        raise ValueError("incomplete tool list")
    if "write_file" not in tools or not valid_tool_schemas(list(tools.values())):
        raise ValueError("missing tool or invalid schemas")
    if not _supports_challenge(tools["write_file"]):
        raise ValueError("unsupported write contract")
    digest, _ = _tool_inventory(pages, list(pages))
    return set(tools), digest

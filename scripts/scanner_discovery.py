"""Bounded inventory for the operator's disposable MCP session."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable

from codex_plugin_scanner.mcp_tool_schema import valid_tool_schemas
from codex_plugin_scanner.native_mcp_discovery_callbacks import decode, valid_digest
from codex_plugin_scanner.native_mcp_discovery_transport import (
    DiscoveryUnavailableError,
    PinnedDiscoveryTransport,
    select,
)

_SCHEMA = "guard.scanner-mcp-disposable.v1"
_MAX_DISCOVERY_PAGES = 4
_MAX_CURSOR_LENGTH = 1024


def check_validator() -> PinnedDiscoveryTransport:
    # Resolve dependencies before launching any server code.
    if not valid_tool_schemas([{"inputSchema": {"type": "object"}}]):
        raise RuntimeError("schema validator unavailable")
    selected = select(deadline=time.monotonic() + 5)
    if selected is None:
        raise RuntimeError("native discovery unavailable")
    return selected


def capture(line: bytes, request: str) -> dict[str, str]:
    return {"id": request, "line_base64": base64.b64encode(line).decode("ascii")}


def _call(transport: PinnedDiscoveryTransport, deadline: float, operation: str, **fields) -> dict:
    wire = json.dumps({"schema": _SCHEMA, "operation": operation, **fields}, separators=(",", ":")).encode("ascii")
    try:
        answer = decode(transport.call(wire, deadline=deadline))
    except DiscoveryUnavailableError as exc:
        raise ValueError("native disposable response unavailable") from exc
    if (
        not isinstance(answer, dict)
        or set(answer) != {"schema", "request_sha256", "body"}
        or answer["schema"] != _SCHEMA
        or answer["request_sha256"] != hashlib.sha256(wire).hexdigest()
        or not isinstance(answer["body"], dict)
    ):
        raise ValueError("unbound disposable response")
    return answer["body"]


def reply(
    transport: PinnedDiscoveryTransport,
    deadline: float,
    raw: dict[str, str],
    *,
    list_page: bool = False,
) -> dict:
    body = _call(transport, deadline, "disposable_reply", capture=raw, list=list_page)
    if set(body) != {"result_json"} or not isinstance(body["result_json"], str):
        raise ValueError("unexpected response")
    result = decode(body["result_json"])
    if not isinstance(result, dict):
        raise ValueError("unexpected response")
    return result


def _supports_challenge(tool: dict) -> bool:
    # Accept a narrow contract without evaluating guest patterns or fetching references.
    schema = tool["inputSchema"]
    properties = schema.get("properties")
    fields = {"path", "content"}
    return (
        tool.get("execution", {}).get("taskSupport", "forbidden") in ("optional", "forbidden")
        and not tool.get("annotations", {}).get("readOnlyHint")
        and not schema.keys()
        - {
            "type",
            "title",
            "description",
            "properties",
            "required",
            "additionalProperties",
        }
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
    list_page: Callable[[dict[str, object]], Awaitable[tuple[dict, dict[str, str]]]],
    transport: PinnedDiscoveryTransport,
    deadline: float,
) -> tuple[set[str], str]:
    pages: list[dict[str, str]] = []
    tools = {}
    cursors: set[str] = set()
    params: dict[str, object] = {}
    for _ in range(_MAX_DISCOVERY_PAGES):
        result, raw = await list_page(params)
        pages.append(raw)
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
    body = await asyncio.to_thread(_call, transport, deadline, "disposable_inventory", pages=pages)
    if set(body) != {"inventory_sha256"} or not valid_digest(body["inventory_sha256"]):
        raise ValueError("invalid inventory")
    return set(tools), body["inventory_sha256"]

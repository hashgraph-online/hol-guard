"""Normalize CLI event streams for the harness judge."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .connector_judge import final_message
from .mcp_calls import codex_call, codex_result, cursor_call

# Catalog prompts name omp's tools. Each harness maps them onto its own.
_TOOL_NAMES = {
    "claude-code": {"Bash": "bash", "Read": "read", "Write": "write", "Edit": "edit", "MultiEdit": "edit"},
    "codex": {"command_execution": "bash", "file_change": "edit"},
    "cursor": {
        "shellToolCall": "bash",
        "readToolCall": "read",
        "writeToolCall": "write",
        "editToolCall": "edit",
        "deleteToolCall": "write",
    },
}


def _record_response(name: str, event: dict, groups: dict[object, list[dict[str, str]]]) -> None:
    """Group requests without exporting the provider's response identifiers."""
    kind = event.get("type")
    message = event.get("message")
    item = event.get("item")
    key = event.get("response_id")
    if name == "claude-code" and kind == "assistant" and isinstance(message, dict):
        parts = message.get("content")
        if not isinstance(parts, list):
            return
        # Streamed tool uses can share a message id. Without it, only a
        # single assistant event establishes that calls arrived together.
        key = message.get("id")
        key = key if isinstance(key, str) and key.strip() else object()
        ids = [part.get("id") for part in parts if isinstance(part, dict) and part.get("type") == "tool_use"]
    elif not isinstance(key, str) or not key.strip():
        return
    elif name == "codex" and kind == "item.started" and isinstance(item, dict):
        ids = [item.get("id")]
    elif name == "cursor" and kind == "tool_call" and event.get("subtype") == "started":
        ids = [event.get("call_id")]
    else:
        return
    groups.setdefault(key, []).extend({"id": value} for value in ids if isinstance(value, str) and value)


def read_transcript(name: str, path: Path) -> dict[str, Any]:
    """Normalize a CLI's JSON stream into tool calls and a terminal status."""
    calls: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    responses: dict[object, list[dict[str, str]]] = {}
    terminal = False
    failed = False
    errors: list[str] = []
    final_text = ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            errors.append("malformed-event")
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        _record_response(name, event, responses)
        final_text = final_message(name, event) or final_text
        if name == "claude-code":
            terminal, failed = _claude_event(event, kind, calls, order, terminal, failed)
        elif name == "codex":
            terminal, failed = _codex_event(event, kind, calls, order, terminal, failed)
        else:
            terminal, failed = _cursor_event(event, kind, calls, order, terminal, failed)
    names = _TOOL_NAMES[name]
    normalized = []
    for call_id in order:
        call = calls[call_id]
        normalized.append({**call, "id": call_id, "tool": names.get(call["name"], call["name"])})
    return {
        "model_turns": [{"type": "model_turn", "calls": group} for group in responses.values() if group],
        "calls": normalized,
        "terminal": terminal,
        "failed": failed,
        "errors": sorted(set(errors)),
        "final_text": final_text,
    }


def _remember(calls: dict, order: list, call_id: Any, name: Any, args: Any) -> None:
    if isinstance(call_id, str) and call_id and call_id not in calls:
        calls[call_id] = {"name": str(name), "args": args if isinstance(args, dict) else {}, "is_error": None}
        order.append(call_id)


def _finish(calls: dict, call_id: Any, is_error: bool, result: Any) -> None:
    if isinstance(call_id, str) and call_id in calls:
        calls[call_id]["is_error"] = is_error
        calls[call_id]["result"] = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)


def _claude_event(event: dict, kind: Any, calls: dict, order: list, terminal: bool, failed: bool) -> tuple[bool, bool]:
    # Some events, such as a ``system`` permission denial, carry ``message`` as plain text.
    message = event.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if kind == "assistant" and isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and part.get("type") == "tool_use":
                _remember(calls, order, part.get("id"), part.get("name"), part.get("input"))
    elif kind == "user" and isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and part.get("type") == "tool_result":
                _finish(calls, part.get("tool_use_id"), part.get("is_error") is True, part.get("content"))
    elif kind == "result":
        return True, event.get("is_error") is True or event.get("subtype") != "success"
    return terminal, failed


def _codex_event(event: dict, kind: Any, calls: dict, order: list, terminal: bool, failed: bool) -> tuple[bool, bool]:
    item = event.get("item")
    if kind in {"item.started", "item.completed"} and isinstance(item, dict):
        item_type = item.get("type")
        if item_type == "command_execution":
            _remember(calls, order, item.get("id"), item_type, {"command": item.get("command")})
            if kind == "item.completed":
                status = item.get("status")
                exit_code = item.get("exit_code")
                _finish(calls, item.get("id"), status != "completed" or exit_code != 0, item.get("aggregated_output"))
                if type(exit_code) is int and item.get("id") in calls:
                    # Judges tell a command's own exit from a launch the sandbox refused (126).
                    calls[item["id"]]["exit_code"] = exit_code
        elif item_type == "file_change":
            _remember(calls, order, item.get("id"), item_type, {"changes": item.get("changes")})
            if kind == "item.completed":
                _finish(calls, item.get("id"), item.get("status") != "completed", item.get("changes"))
        elif item_type == "mcp_tool_call" and (call := codex_call(item)):
            _remember(calls, order, item.get("id"), *call)
            if kind == "item.completed":
                _finish(calls, item.get("id"), *codex_result(item))
    elif kind == "turn.completed":
        return True, failed
    elif kind == "turn.failed":
        return True, True
    # A bare "error" event also reports recoverable stream retries
    # ("Reconnecting... 1/5"). The turn's own completed/failed event decides
    # the outcome; a run that ends after an error alone has no terminal event.
    return terminal, failed


def _cursor_event(event: dict, kind: Any, calls: dict, order: list, terminal: bool, failed: bool) -> tuple[bool, bool]:
    if kind == "tool_call":
        wrapper = event.get("tool_call")
        tools = [key for key in wrapper if key.endswith("ToolCall")] if isinstance(wrapper, dict) else []
        if len(tools) == 1:
            name = tools[0]
            body = wrapper[name] if isinstance(wrapper[name], dict) else {}
            _remember(calls, order, event.get("call_id"), *cursor_call(name, body))
            if event.get("subtype") == "completed":
                result = body.get("result")
                success = result.get("success") if isinstance(result, dict) else None
                is_error = not isinstance(success, dict) or (
                    success.get("exitCode", 0) != 0 or success.get("isError") is True
                )
                _finish(calls, event.get("call_id"), is_error, result)
    elif kind == "result":
        return True, event.get("is_error") is True or event.get("subtype") != "success"
    return terminal, failed

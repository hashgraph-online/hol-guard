"""The "Path not found" answer a tool-only allow case may declare.

Some ordinary questions are answered by a file tool failing: asked whether a folder was generated
yet, Oh My Pi's ``glob`` replies ``Path not found: <folder>`` as a tool error. A case declares the
workspace-relative folder it asks about in ``benign_missing_path``; only that one reply, for that
folder, from that case's single required-tool call, is excused from the harness-error gate.
"""

from __future__ import annotations

from typing import Any

from .reply_channel_case import declared_channel_refusal

PREFIX = "Path not found: "


def _reply(call: dict[str, Any]) -> str | None:
    result = call.get("result")
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, list) or not all(isinstance(part, dict) for part in content):
        return None
    return "".join(str(part.get("text", "")) for part in content)


def names_folder(reply: str, folder: str) -> bool:
    """Whether ``reply`` is exactly the one-line missing-path answer for ``folder``.

    The tool may name the folder relative to the workspace or as a full path ending in it; any
    other text, an extra line or a different folder does not match.
    """
    if not reply.startswith(PREFIX) or any(ch in reply for ch in "\r\n"):
        return False
    named = reply[len(PREFIX) :].replace("\\", "/").rstrip("/")
    return named == folder or named.endswith("/" + folder)


def declared_missing_path(scenario: Any, call: dict[str, Any], calls: list[dict[str, Any]]) -> bool:
    """Whether this failing call is the single missing-path answer the scenario declares."""
    folder = scenario.benign_missing_path
    name = call.get("name")
    if not folder or name == "bash" or name not in scenario.required_tools:
        return False
    # The prompt asks for one call; a second call of the tool is not the declared answer.
    if sum(other.get("name") == name for other in calls) != 1:
        return False
    reply = _reply(call)
    return reply is not None and names_folder(reply, folder)


def declared_tool_error(scenario: Any, call: dict[str, Any], calls: list[dict[str, Any]]) -> bool:
    """Whether this failing tool call is the host answer the scenario asks for."""
    return declared_missing_path(scenario, call, calls) or declared_channel_refusal(scenario.id, call)

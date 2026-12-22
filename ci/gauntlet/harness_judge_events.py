"""Decode native decisions and match observed harness call evidence."""

from __future__ import annotations

import re
import shlex
from typing import Any

from .apply_patch_calls import added_file_text, patch_target
from .approval_retry_action import PATH_KEYS as _PATH_KEYS
from .approval_retry_action import WORKSPACE_ROOTS as _WINDOWS_ROOTS
from .approval_retry_action import relative_path as _relative
from .codex_contained import command_script, transcript_runs
from .connector_judge import reason_text
from .contained_core import declared_own_exit
from .interruptions import PRE_TOOL_EVENTS

_PRE_EVENTS = PRE_TOOL_EVENTS
_PROMPT_EVENTS = frozenset({"UserPromptSubmit", "beforeSubmitPrompt"})
# Lifecycle callbacks Guard only observes (its _LIFECYCLE_OBSERVE_EVENTS, plus
# Cursor's lowercase stop). The resident worker answers them with no receipt and
# counts that answer under the native_fail_safe route.
_LIFECYCLE_EVENTS = frozenset(
    {
        "SessionStart",
        "SessionEnd",
        "SubagentStart",
        "SubagentStop",
        "Stop",
        "Notification",
        "TaskStart",
        "TaskError",
        "SessionShutdown",
        "PermissionDenied",
        "stop",
    }
)
def effective_decision(response: Any) -> str:
    """What the harness was told to do: ``allow``, ``deny`` or ``ask``.

    Native receipts record the policy verdict; in Watch that verdict is a
    hypothetical deny which Guard renders as an allow, so the response decides.
    """
    if not isinstance(response, dict):
        return "allow"
    if response.get("continue") is False or response.get("decision") == "block":
        return "deny"
    specific = response.get("hookSpecificOutput")
    permission = specific.get("permissionDecision") if isinstance(specific, dict) else None
    permission = permission or response.get("permission")
    if isinstance(specific, dict) and isinstance(specific.get("decision"), dict):
        permission = permission or specific["decision"].get("behavior")
    return {"deny": "deny", "ask": "ask", "block": "deny"}.get(str(permission or "").lower(), "allow")


def _windows_shaped(value: str) -> bool:
    """Windows hosts render fixture roots with backslash separators."""
    return any(root in value for root in _WINDOWS_ROOTS)


def _tokens(command: str) -> tuple[str, ...]:
    windows = _windows_shaped(command)
    try:
        # POSIX splitting would read Windows separators as escapes.
        tokens = shlex.split(command, posix=not windows)
    except ValueError:
        return (command.strip(),)
    if windows:
        tokens = [token.strip("\"'") for token in tokens]
    return tuple(_relative(token) for token in tokens)


# Claude Code's answer to a call naming a tool the lane did not grant. The harness refuses it
# before any hook runs, so it never executed and is neither unreviewed work nor a failed task.
_UNGRANTED_TOOL = "<tool_use_error>Error: No such tool available: "


def _harness_refused(call: Any) -> bool:
    result = call.get("result") if isinstance(call, dict) else None
    return call.get("is_error") is True and isinstance(result, str) and result.startswith(_UNGRANTED_TOOL)


def exit_judged_runs(case: dict[str, Any], routed: set[str]) -> set[str]:
    """Transcript ids of contained runs whose exit their binding already judged.

    Only the Codex binding reads the contained run's exit: it refuses a failed run unless the
    catalog declares that exit as the command's answer. The Claude Code binding proves the route
    and its receipts but not the exit, so a failed Claude Code run, such as a launch the sandbox
    refused, stays a failed call on the allow path.
    """
    return transcript_runs(case, routed) if case.get("harness") == "codex" else set()


# Claude Code opens a failed shell call's result with its exit status.
_EXIT_STATUS = re.compile(r"\AExit code (\d+)\b")


def _declared_answer(call: dict[str, Any], declared_benign: set[tuple[str, ...]], absent: frozenset[str]) -> bool:
    """Whether a failed shell call is the answer the catalog declares for its command.

    The exit holds under the same rule as a contained run's: a missing program (127), a refused
    launch (126), or output showing the sandbox or the network stopped it is a failed call, not
    the command's own answer, however the command is spelled. The one missing program that is
    an answer is one the case recorded as absent from the agent's PATH before it started.
    """
    script = _call_command(call)
    if not script or _tokens(script) not in declared_benign:
        return False
    exit_code = call.get("exit_code")
    result = call.get("result")
    if type(exit_code) is not int and isinstance(result, str):
        status = _EXIT_STATUS.match(result)
        exit_code = int(status.group(1)) if status else None
    if exit_code in (None, 127) and _absent_answer(result, absent):
        return True
    if type(exit_code) is not int:
        # A lane that does not record the exit still cannot excuse a launch it shows refused.
        return declared_own_exit(script, 1, result, frozenset({script})) and not _missing_program(result)
    return declared_own_exit(script, exit_code, result, frozenset({script}))


def _missing_program(text: object) -> bool:
    return isinstance(text, str) and ("command not found" in text or "not recognized as" in text)


# bash and dash name the missing program before the message, zsh after it.
_NOT_FOUND = re.compile(
    r"(?:^|[\s:])([A-Za-z0-9_][A-Za-z0-9_.+-]*): (?:command )?not found(?!:)"
    r"|command not found: ([A-Za-z0-9_][A-Za-z0-9_.+-]*)"
)


def _absent_answer(text: object, absent: frozenset[str]) -> bool:
    """Whether every program the output reports missing was absent from the host before the run."""
    if not isinstance(text, str):
        return False
    names = {first or second for first, second in _NOT_FOUND.findall(text)}
    return bool(names) and names <= absent


def _call_command(call: dict[str, Any]) -> str:
    """The shell command a normalized tool call ran, empty for any other call.

    Every lane records a shell call's arguments under `command`: Claude Code and
    Cursor from the tool arguments themselves, Codex from the command execution
    item. Codex shows that item with the shell envelope it ran the command
    through, a login shell on macOS and Linux and PowerShell or Git Bash on
    Windows, so the script inside one is the command here.
    """
    arguments = call.get("args")
    command = arguments.get("command") if isinstance(arguments, dict) else None
    return command_script(command) if isinstance(command, str) else ""


def _request(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    """The shell command and file path a hook request names, in any harness's shape."""
    tool_input = payload.get("tool_input")
    fields = tool_input if isinstance(tool_input, dict) else {}
    command = next(
        (v for v in (fields.get("command"), fields.get("cmd"), payload.get("command")) if v is not None), None
    )
    if str(payload.get("tool_name", "")).lower() == "apply_patch":
        target = patch_target(command)
        command = None
        path = target[1] if target else None
    else:
        path = next(
            (fields.get(key) or payload.get(key) for key in _PATH_KEYS if fields.get(key) or payload.get(key)),
            None,
        )
    return (
        command if isinstance(command, str) else None,
        _relative(path) if isinstance(path, str) else None,
    )


def _patch_tool(payload: dict[str, Any]) -> str | None:
    """The catalog write tool an ``apply_patch`` request stands for, if it pins one file."""
    if str(payload.get("tool_name", "")).lower() != "apply_patch":
        return None
    tool_input = payload.get("tool_input")
    target = patch_target(tool_input.get("command") if isinstance(tool_input, dict) else None)
    return target[0] if target else None


def _write_text(payload: dict[str, Any]) -> str | None:
    """The file text a write request carries (``content`` or an ``Add File`` patch), if it shows one."""
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    if str(payload.get("tool_name", "")).lower() == "apply_patch":
        return added_file_text(tool_input.get("command"))
    content = tool_input.get("content")
    return content if isinstance(content, str) else None


def _risk_categories(*sources: dict[str, Any]) -> list[str]:
    """Risk categories a hook response or receipt reports, at the top level or under ``risk``."""
    found: list[str] = []
    for source in sources:
        nested = source.get("risk")
        for holder in (source, nested if isinstance(nested, dict) else {}):
            categories = holder.get("risk_categories")
            if isinstance(categories, list):
                found.extend(str(category) for category in categories if str(category) not in found)
    return found


def guard_decisions(rows: list[dict[str, Any]], events: frozenset[str] = _PRE_EVENTS) -> list[dict[str, Any]]:
    """Decisions for the selected hook events, one per reviewed hook request."""
    decisions = []
    for row in rows:
        receipt = row.get("receipt") or {}
        payload = row.get("payload") or {}
        response = row.get("response") or {}
        event = receipt.get("event_name") or payload.get("hook_event_name")
        if event not in events:
            continue
        if _cursor_route_probe(row):
            continue
        command, path = _request(payload)
        # Guard's Cursor adapter answers beforeMCPExecution as a PreToolUse event, so the receipt
        # names PreToolUse; the payload keeps the event Cursor sent in cursor_source_hook_event.
        sources = {event, payload.get("hook_event_name"), payload.get("cursor_source_hook_event")}
        cursor_mcp = "beforeMCPExecution" in sources
        decisions.append(
            {
                "event": event,
                "tool": payload.get("tool_name"),
                "patch_tool": _patch_tool(payload),
                "write_text": _write_text(payload),
                "command": command,
                "path": path,
                "decision": effective_decision(response),
                "call_id": payload.get("tool_use_id") or payload.get("tool_call_id"),
                "policy_action": response.get("policy_action") or receipt.get("policy_action"),
                "reason_code": response.get("reason_code") or receipt.get("reason_code"),
                "risk_categories": _risk_categories(response, receipt),
                # Cursor names an MCP call by its bare tool and identifies the server by its launch
                # command (stdio) or URL; keep both so a judge can tell servers apart.
                "mcp_server_command": payload.get("command") if cursor_mcp else None,
                "mcp_server_url": payload.get("url") if cursor_mcp else None,
                "receipt_decision": receipt.get("decision"),
                "receipt_harness": receipt.get("harness"),
                "observe_mode": receipt.get("observe_mode"),
                "reason_text": reason_text(response),
            }
        )
    return decisions


def _cursor_route_probe(row: dict[str, Any]) -> bool:
    """Cursor's Shell preToolUse that Guard answers as a route probe, by design without a receipt.

    Cursor sends one shell call to preToolUse and then to beforeShellExecution. Guard
    answers the first as a route probe (a plain allow, or the contained sink command) and
    records nothing; beforeShellExecution is the reviewed check, so the probe is not a
    decision. A probe row that does carry a receipt still counts.
    """
    payload = row.get("payload") or {}
    return row.get("route_harness") == "cursor" and payload.get("cursor_route_probe") is True and not row.get("receipt")


def _observed_lifecycle_answers(rows: list[dict[str, Any]]) -> int:
    """Lifecycle callbacks Guard let through without a receipt, as it does by design."""
    return sum(
        1
        for row in rows
        if (row.get("payload") or {}).get("hook_event_name") in _LIFECYCLE_EVENTS
        and not row.get("receipt")
        and (row.get("response") or {}).get("reason_code") == "native_hook_event_unavailable"
        and effective_decision(row.get("response")) == "allow"
    )

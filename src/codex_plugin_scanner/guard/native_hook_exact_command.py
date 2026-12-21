"""Resident exact-command block adapters for allowed hook decisions."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .native_payload_facts import native_hook_facts_payload


@dataclass(frozen=True, slots=True)
class NativeExactCommandBlockResult:
    """Resident result for the allowed PreToolUse exact-command check."""

    response: dict[str, object] | None
    facts_available: bool
    command_available: bool
    failure_code: str | None = None


def exact_completion(
    answer: Mapping[str, object], edge_hint: object, deadline: float | None
) -> NativeExactCommandBlockResult | None:
    """Decode a terminal answer. Only stamps go to the helper for an earlier resident."""
    facts = answer.get("facts_available")
    command = answer.get("command_available")
    value = answer.get("value")
    if not isinstance(facts, bool) or not isinstance(command, bool) or answer.get("needs_lookup") is not False:
        return None
    if "value" not in answer or (value is not None and not isinstance(value, dict)):
        return None
    route = answer.get("completion")
    if "completion" not in answer:
        from .mdm.runtime_request import runtime_answer

        stamps = {
            "edge_hint": edge_hint is True,
            "facts_available": facts,
            "command_available": command,
            "needs_lookup": False,
            "has_response": value is not None,
        }
        plan = runtime_answer(
            "native-hook-exact-completion-v1",
            "hook-edge-handoff",
            {"exact_completion": stamps},
            timeout_seconds=1.0,
            deadline=deadline,
            output_limit=1024,
            allow_bundled_helper=True,
        )
        route = plan.get("completion") if plan else None
    if isinstance(route, str) and route in {"native_payload_facts_unavailable", "native_command_facts_unavailable"}:
        return NativeExactCommandBlockResult(None, facts, command, route)
    if route == "block" and isinstance(value, dict):
        return NativeExactCommandBlockResult(dict(value), facts, command)
    if route == "continue" and value is None and facts and (command or edge_hint is not True):
        return NativeExactCommandBlockResult(None, facts, command)
    return None


def native_exact_command_block_response(
    store: object,
    *,
    harness: str,
    command: str | None,
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    from .native_hook_render import _saved_approval_response

    if command is None or edge_hint is False:
        return None
    answer = _saved_approval_response(
        store,
        harness,
        native_result,
        workspace,
        deadline,
        {"check": "command", "command": command, "edge_hint": edge_hint},
    )
    return answer if isinstance(answer, dict) else None


def native_allowed_exact_command_block_response(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> NativeExactCommandBlockResult:
    """Ask Rust to derive and check an allowed hook's exact command."""

    from .native_hook_render import _saved_approval_response

    selector = {
        "check": "command",
        "payload": native_hook_facts_payload(payload, harness=harness),
        "edge_hint": edge_hint,
    }
    result = _saved_approval_response(
        store,
        harness,
        native_result,
        workspace,
        deadline,
        selector,
        render_kind="exact_command_block",
        include_exact_command_facts=True,
    )
    if isinstance(result, NativeExactCommandBlockResult):
        return result
    return NativeExactCommandBlockResult(None, False, False, "native_payload_facts_unavailable")


__all__ = [
    "NativeExactCommandBlockResult",
    "native_allowed_exact_command_block_response",
    "native_exact_command_block_response",
]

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
    return NativeExactCommandBlockResult(None, False, False)


__all__ = [
    "NativeExactCommandBlockResult",
    "native_allowed_exact_command_block_response",
    "native_exact_command_block_response",
]

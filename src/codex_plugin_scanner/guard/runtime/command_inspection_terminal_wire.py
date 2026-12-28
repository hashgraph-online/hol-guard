"""Private terminal result envelope for the existing local resident inspect reply.

No native transport, decision, registry lookup, command execution or authority
is acquired here. Only already-public terminal display facts are admissible.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .command_model import CanonicalCommand

VERSION = "guard.command-inspection-terminal.v1"
OFFER_FIELD = "_inspection_terminal_offer"
REPLY_FIELD = "_inspection_terminal"
_HTTP_CAP = 1024 * 1024
_FRAME_CAP = 16 * 1024 * 1024
_FACT_CAP = _HTTP_CAP - 64 * 1024
_DISPLAY_MARGIN = 20 * 1024
_STATIC_EXPANSION = 16 * 1024


@dataclass(frozen=True, slots=True)
class TerminalInspection:
    wire: str


def canonical_preview(command: CanonicalCommand | None) -> dict[str, object] | None:
    if command is None:
        return None
    return {
        "model": command.to_dict(),
        "normalized": command.normalized_text,
        "wrappers": list(command.wrapper_chain),
    }


def unavailable_facts(
    command: str, canonical: CanonicalCommand | None = None, *, failed: bool = False, code: str | None = None
) -> dict[str, object]:
    return {
        "command": command.strip(),
        "branch": "unavailable",
        "failed": failed,
        "code": code,
        "canonical": canonical_preview(canonical),
    }


def _admissible(value: object, depth: int = 0) -> bool:
    if depth > 96:
        return False
    if isinstance(value, str):
        return type(value) is str and not any(0xD800 <= ord(c) <= 0xDFFF for c in value)
    if value is None or type(value) is bool:
        return True
    if type(value) is int:
        return -9_007_199_254_740_991 <= value <= 9_007_199_254_740_991
    if type(value) is list:
        return len(value) <= 4096 and all(_admissible(item, depth + 1) for item in value)
    if type(value) is dict:
        return len(value) <= 4096 and all(
            type(key) is str and _admissible(key, depth + 1) and _admissible(item, depth + 1)
            for key, item in value.items()
        )
    # Floats, custom serializers, tuples and unsupported Python code units
    # keep the unmodified old renderer. Do not reinterpret their JSON form.
    return False


def _ascii_upper(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2 * 6 + 2


def _fits(facts: dict[str, object], size: int) -> bool:
    branch = facts.get("branch")
    extra = 0
    if branch == "no_match" or branch == "unavailable" and facts.get("canonical") is None:
        command = facts["command"]
        if not isinstance(command, str):
            return False
        extra += _ascii_upper(command)
    if branch == "review":
        for group, key in (("extensions", "extension_id"), ("rules", "rule_id")):
            rows = facts[group]
            if not isinstance(rows, list):
                return False
            for row in rows:
                item = row.get(key) if isinstance(row, dict) else None
                if not isinstance(item, str):
                    return False
                extra += _ascii_upper(item) + 1
    return (
        size <= _FACT_CAP
        and size + extra + _STATIC_EXPANSION + _DISPLAY_MARGIN <= _HTTP_CAP
        and size * 2 + 512 <= _FRAME_CAP
    )


def capture(
    offer: str | None, build: Callable[[], dict[str, object]]
) -> TerminalInspection | None:
    """Capture exact terminal facts once, or keep the old output expression."""

    if offer != VERSION:
        return None
    try:
        facts = build()
        command = facts.get("command")
        if not isinstance(command, str) or not command or "\0" in command:
            return None
        envelope = {"schema": VERSION, "facts": facts}
        if not _admissible(envelope):
            return None
        wire = json.dumps(envelope, ensure_ascii=True, separators=(",", ":"))
        if not _fits(facts, len(wire)):
            return None
        return TerminalInspection(wire)
    except (AttributeError, KeyError, ValueError, TypeError, RecursionError, OverflowError):
        # The legacy expression still sees the original local state. No review,
        # effect evaluation or risk request is repeated.
        return None

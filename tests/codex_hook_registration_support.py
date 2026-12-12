"""Test client for the resident's Codex registration operations."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from codex_plugin_scanner.guard.codex_config import _Wire
from codex_plugin_scanner.guard.codex_hook_self_binding import answer_text, ask_hook_owners


def legacy_binding_fields(
    *,
    expected_bindings: Sequence[Mapping[str, object]],
    current_argv: Sequence[str],
    legacy_argv: Sequence[str],
    legacy_status_messages: Collection[str],
) -> dict[str, object]:
    """What a pre-manifest handler of the current package is matched against."""

    return {
        "expected": json.dumps(list(expected_bindings), separators=(",", ":")),
        "argv": list(current_argv),
        "legacy_argv": list(legacy_argv),
        "statuses": sorted(legacy_status_messages),
    }


def exact_legacy_hook_bindings(
    hooks: Mapping[str, object],
    *,
    expected_bindings: Sequence[Mapping[str, object]],
    current_argv: Sequence[str],
    legacy_argv: Sequence[str],
    legacy_status_messages: set[str],
    windows: bool | None = None,
) -> list[dict[str, object]]:
    """Select exact current-package entries for explicit pre-manifest adoption."""

    wire = _Wire(hooks)
    answer = ask_hook_owners(
        "legacy",
        windows=windows,
        hooks=wire.text(hooks),
        **legacy_binding_fields(
            expected_bindings=expected_bindings,
            current_argv=current_argv,
            legacy_argv=legacy_argv,
            legacy_status_messages=legacy_status_messages,
        ),
    )
    return wire.decode(answer_text(answer, "bindings"))


def _live(command: str, windows: bool | None) -> dict[str, Any]:
    return ask_hook_owners("live", windows=windows, command=command)


def is_live_guard_codex_hook_command(command: str, *, windows: bool | None = None) -> bool:
    """Whether ``command`` runs a Guard Codex hook handler of any generation."""

    return _live(command, windows).get("live") is True


def missing_guard_hook_program(command: str, *, windows: bool | None = None) -> str | None:
    """Return the absolute launcher or bridge path a Guard hook needs that no longer exists.

    Codex cannot start such a handler, so it gives no protection. Bare names
    resolve through PATH at launch time and are not checked here.
    """

    missing = _live(command, windows).get("missing")
    return missing if isinstance(missing, str) else None


def require_codex_hook_owner(
    command: str,
    *,
    ownership: str,
    windows: bool | None = None,
    coordinate: str | None = None,
    source_path: str | None = None,
) -> None:
    """Reject competing Guard handlers without silently adopting or deleting them.

    The native runtime decides whether the handler runs Guard and writes the
    refusal: where the handler is, what it runs, that Guard changed nothing,
    and the one edit that clears it.
    """

    conflict = ask_hook_owners(
        "owner",
        windows=windows,
        command=command,
        ownership=ownership,
        coordinate=coordinate,
        source_path=source_path,
    ).get("conflict")
    if isinstance(conflict, str):
        raise RuntimeError(conflict)


def _matches(hooks: object, windows: bool | None) -> dict[str, Any]:
    return ask_hook_owners("matches", windows=windows, hooks=_Wire(hooks).text(hooks))


def live_owned_codex_event_matches(hooks: object, *, windows: bool | None = None) -> dict[str, bool]:
    """Return which managed Codex events still route a live Guard handler."""

    found = _matches(hooks, windows).get("matches")
    if not isinstance(found, dict):
        raise RuntimeError("codex_hook_owners answered without matches")
    return {str(event_name): matched is True for event_name, matched in found.items()}


def live_guard_codex_hooks_intercept(hooks: object, *, windows: bool | None = None) -> bool:
    """Return whether live Codex config still routes Guard's launchable intercept hooks."""

    return _matches(hooks, windows).get("intercept") is True


__all__ = [
    "exact_legacy_hook_bindings",
    "is_live_guard_codex_hook_command",
    "live_guard_codex_hooks_intercept",
    "live_owned_codex_event_matches",
    "missing_guard_hook_program",
    "require_codex_hook_owner",
]

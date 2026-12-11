"""Resident posture queries used by hook and CLI adapters."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path


def native_evaluation_has_terminal_policy_action(
    harness: str,
    evaluation: Mapping[str, object],
    *,
    guard_home: Path | None = None,
) -> bool | None:
    """Return whether a resident evaluation has a terminal policy action."""

    from .native_hook_render import native_render_cli

    params: dict[str, object] = {"evaluation": {"artifacts": evaluation.get("artifacts")}}
    rendered = native_render_cli("terminal_policy_action", harness, params, guard_home=guard_home)
    if not isinstance(rendered, tuple) or rendered[1] is None:
        return None
    value = rendered[1].get("value")
    return value if isinstance(value, bool) else None


def native_recording_only_for_binding(
    binding: Mapping[str, object] | None,
    harness: object,
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> bool:
    """Return whether the resident reads an acknowledged binding as recording only."""

    from .native_hook_render import native_render_cli

    params: dict[str, object] = {"binding": None if binding is None else dict(binding), "harness": harness}
    rendered = native_render_cli("binding_recording_only", "codex", params, guard_home=guard_home, deadline=deadline)
    if not isinstance(rendered, tuple) or rendered[1] is None:
        return False
    return rendered[1].get("value") is True


__all__ = ["native_evaluation_has_terminal_policy_action", "native_recording_only_for_binding"]

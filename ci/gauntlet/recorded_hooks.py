"""Keep a harness's hook questions where the lane's judge can read them.

The native hook command asks a live resident first and the daemon only when the resident
defers. ``GuardTap`` records the daemon's hook worker, so a call the resident answered by
itself leaves no row and the judge must report it as run without a review.

On Unix these lanes start the daemon without its fast path, and no resident answers the hook
command. On Windows they start it with the fast path, because an installed Windows Guard can
decide a contained call differently there. The hook command's own switch then sends each hook
through the daemon, which asks the same resident and leaves the row. What this skips is the
hook command's direct connection to the resident, not a decision; the runtime's tests cover it.
"""

from __future__ import annotations

# The switches the native hook commands read; see ``codex_hook_bridge_direct.rs``.
_DIRECT_SWITCHES = {
    "claude-code": "HOL_GUARD_CLAUDE_DIRECT_HOOK",
    "codex": "HOL_GUARD_CODEX_DIRECT_HOOK",
    "cursor": "HOL_GUARD_CURSOR_DIRECT_HOOK",
    "omp": "HOL_GUARD_PI_DIRECT_HOOK",
    "pi": "HOL_GUARD_PI_DIRECT_HOOK",
}
_BOUNDED_SWITCH = "HOL_GUARD_BOUNDED_DIRECT_HOOK"


def recorded_hook_environment(harness: str, *, fast_path: bool) -> dict[str, str]:
    """The environment that keeps ``harness``'s hooks on the recorded route."""

    if not fast_path:
        return {}
    return {_DIRECT_SWITCHES.get(harness, _BOUNDED_SWITCH): "0"}

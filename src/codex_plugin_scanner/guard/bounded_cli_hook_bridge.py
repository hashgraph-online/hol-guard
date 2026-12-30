"""Import compatibility for the bounded hook launchers already stored by 3.62/3.63.

Keep the persisted Python entrypoints, not the retired decision/transport
implementation. The selected native runtime still owns the hook.
"""

from collections.abc import Sequence

from .cli import runtime_forward


def main_from_argv(argv: Sequence[str]) -> int:
    """Former positional stored launcher; hand it to the current transport."""
    return runtime_forward.run_stored_command(["__guard-bounded-hook", *argv], retained_entry=True)


def forward_native(argv: Sequence[str], feature: str, mode: str, timeout: float) -> int:
    """Former OpenCode launcher; preserve its exact four-argument call."""
    return runtime_forward.forward_native(argv, feature, "bounded-hook-bridge", mode, timeout, retained_entry=True)


__all__ = ["forward_native", "main_from_argv"]

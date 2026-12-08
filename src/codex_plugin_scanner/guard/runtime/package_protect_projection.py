"""Shared identity for local package protect flows."""

from __future__ import annotations

import sys

from .harness_attribution import (
    resolve_environment_harness,
    resolve_parent_process_harness,
    resolve_signed_parent_process_harness,
)

LOCAL_SUPPLY_CHAIN_HARNESS = "guard-cli"


def resolve_local_supply_chain_harness() -> str:
    """Attribute intercepted package commands to the harness that invoked them.

    Package shims spawn ``hol-guard protect`` inside the environment of the
    shell that ran the command, so an AI harness that executed it leaves its
    runtime env markers there. The resolved slug feeds request identity,
    receipts, and user-facing attribution only; policy scoping stays keyed on
    the synthetic guard-cli artifact harness, which the invoking process
    cannot influence.
    """

    return resolve_environment_harness() or resolve_parent_process_harness() or LOCAL_SUPPLY_CHAIN_HARNESS


def package_posture_candidate() -> str | None:
    """The harness an intercepted package command may take its own posture from.

    The environment markers name the candidate. Only macOS can verify a
    harness's signature, so elsewhere there is none and the global posture
    applies.
    """

    from ..native_runner_authority import NativeRunnerAuthorityError

    if sys.platform != "darwin":
        return None
    try:
        return resolve_environment_harness()
    except NativeRunnerAuthorityError:
        return None


def signed_parent_is(harness: str) -> bool:
    """Whether ``harness`` itself ran this package command.

    Any command can set a harness's environment markers or run a binary
    renamed after it, so neither selects a posture: the harness must be the
    nearest program above the command, past only shells and plain wrappers,
    and the kernel must report it running the harness's own signed executable.
    """

    from ..native_runner_authority import NativeRunnerAuthorityError

    try:
        return resolve_signed_parent_process_harness() == harness
    except NativeRunnerAuthorityError:
        return False


__all__ = [
    "LOCAL_SUPPLY_CHAIN_HARNESS",
    "package_posture_candidate",
    "resolve_local_supply_chain_harness",
    "signed_parent_is",
]

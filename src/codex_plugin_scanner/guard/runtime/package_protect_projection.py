"""Shared identity for local package protect flows."""

from __future__ import annotations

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


def resolve_package_posture_harness() -> str | None:
    """The harness whose own protection posture an intercepted package command uses.

    A user can set one harness to Watch. Any command can set a harness's
    environment markers or run a binary renamed after it, so neither selects a
    posture: the nearest harness among the parent processes must be the one
    the markers name, and the kernel must report that process signed by the
    harness's publisher. Otherwise, or when attribution is unavailable, the
    global posture applies.
    """

    from ..native_runner_authority import NativeRunnerAuthorityError

    try:
        environment = resolve_environment_harness()
        if environment is None:
            return None
        return environment if resolve_signed_parent_process_harness() == environment else None
    except NativeRunnerAuthorityError:
        return None


__all__ = ["LOCAL_SUPPLY_CHAIN_HARNESS", "resolve_local_supply_chain_harness", "resolve_package_posture_harness"]

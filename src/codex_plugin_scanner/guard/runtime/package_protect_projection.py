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


def signed_package_harness() -> str | None:
    """The harness that ran this intercepted package command, or ``None``.

    Any command can set a harness's environment markers or run a binary
    renamed after it, and a harness's own shell need not carry its markers at
    all (Devin sets ``DEVIN_PROJECT_DIR`` for hooks only), so neither one
    selects a posture. The harness must be the nearest program above the
    command, past only the package shim, shells and plain wrappers, and the
    kernel must report it running the harness's own signed executable. Only
    macOS can verify that signature, so elsewhere there is no answer and the
    global posture applies.
    """

    from ..native_runner_authority import NativeRunnerAuthorityError

    if sys.platform != "darwin":
        return None
    try:
        return resolve_signed_parent_process_harness()
    except NativeRunnerAuthorityError:
        return None


__all__ = [
    "LOCAL_SUPPLY_CHAIN_HARNESS",
    "resolve_local_supply_chain_harness",
    "signed_package_harness",
]

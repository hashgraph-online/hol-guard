"""Always allow on a changed script's review allows the script's new version.

The resident owns the changed-identity lookup, grant revision fence, command
state preservation and sibling selector. This module presents that answer to
approval resolution and sends selected siblings through the existing
approval-gate and continuation path.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Sequence

from ..approval_gate_types import ApprovalGateError, ApprovalGateInput
from ..native_local_cli_reallow import (
    LocalCliReallowUnavailableError,
    native_local_cli_reallow,
)
from ..store import GuardStore

_LOGGER = logging.getLogger(__name__)


def _allow_held_siblings(
    store: GuardStore,
    *,
    request_ids: Sequence[str],
    approval_gate_input: ApprovalGateInput | None,
    now: str,
) -> int:
    """Run the existing gate-bound one-time approval presentation."""

    from ..approvals import bulk_allow_read_only_once

    if not request_ids:
        return 0
    outcome = bulk_allow_read_only_once(
        store=store,
        request_ids=list(request_ids),
        approval_gate_input=approval_gate_input,
        now=now,
    )
    count = outcome.get("resolved_count")
    return count if isinstance(count, int) else 0


def reallow_changed_cli(
    store: GuardStore,
    *,
    request_id: str,
    approval_gate_input: ApprovalGateInput | None,
    now: str,
) -> dict[str, object] | None:
    """Ask the resident to move a changed CLI's existing allow, never raising."""

    from ..native_policy_snapshot import notify_native_policy_mutation

    try:
        notify_native_policy_mutation(store.guard_home)
        try:
            payload = native_local_cli_reallow(
                store,
                phase="reallow",
                request_id=request_id,
                now=now,
            )
        finally:
            notify_native_policy_mutation(store.guard_home)
    except (LocalCliReallowUnavailableError, OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        _LOGGER.warning("Changed CLI re-allow unavailable (%s)", type(error).__name__)
        return {"status": "failed", "error": type(error).__name__}
    if payload.get("status") != "allowed":
        return None
    cli_id = payload.get("cli_id")
    identity_hash = payload.get("identity_hash")
    revision = payload.get("revision")
    if not isinstance(cli_id, str) or not isinstance(identity_hash, str) or type(revision) is not int:
        return {"status": "failed", "error": "ValueError"}
    # The origin approval's stripe is still locked. Siblings are resolved by
    # the outer approval wrapper after that stripe has been released.
    return {
        "status": "allowed",
        "cli_id": cli_id,
        "identity_hash": identity_hash,
        "revision": revision,
        "held_allowed_once": 0,
    }


def finalize_reallow_siblings(
    store: GuardStore,
    *,
    request_id: str,
    changed_cli: dict[str, object],
    approval_gate_input: ApprovalGateInput | None,
    now: str,
) -> None:
    """Ask the resident for siblings, then present eligible ones once."""

    cli_id = changed_cli.get("cli_id")
    identity_hash = changed_cli.get("identity_hash")
    revision = changed_cli.get("revision")
    if (
        changed_cli.get("status") != "allowed"
        or not isinstance(cli_id, str)
        or not isinstance(identity_hash, str)
        or type(revision) is not int
    ):
        return
    try:
        payload = native_local_cli_reallow(
            store,
            phase="siblings",
            request_id=request_id,
            now=now,
            cli_id=cli_id,
            identity_hash=identity_hash,
            expected_revision=revision,
        )
        if payload.get("status") == "skipped":
            changed_cli["siblings_skipped"] = "local_cli_revision_changed"
            return
        request_ids = payload.get("request_ids")
        if payload.get("status") != "ready" or not isinstance(request_ids, list):
            raise LocalCliReallowUnavailableError
        changed_cli["held_allowed_once"] = _allow_held_siblings(
            store,
            request_ids=[item for item in request_ids if isinstance(item, str)],
            approval_gate_input=approval_gate_input,
            now=now,
        )
    except (
        ApprovalGateError,
        LocalCliReallowUnavailableError,
        OSError,
        RuntimeError,
        ValueError,
        sqlite3.Error,
    ) as error:
        # A failed sibling approval never rolls back the origin's resolution.
        _LOGGER.warning("Held calls on the changed CLI stay pending (%s)", type(error).__name__)


__all__ = ["finalize_reallow_siblings", "reallow_changed_cli"]

"""The policy-integrity steps the daemon's own policy writes still need.

The daemon answers ``POST /v1/policy/decisions`` and ``/v1/policy/clear``
itself: it checks the approval gate, holds the generation lock and writes the
rows through the resident store, which signs them. The key store and the
trusted control state stay here, so the daemon asks for the key and the
generation it advances from before the write, and hands back the state the
resident advanced to after it.

The daemon can hold ``policy-integrity-generation.lock`` across the write
or request bounded finalization that acquires the lock here.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any, cast

from ..library_call_deadline import LIBRARY_CALL_DEADLINE
from ..store import GuardStore
from ..store_policy_integrity_handoff import (
    persist_policy_integrity_write,
    policy_integrity_material,
    prepare_policy_integrity_write,
)


def _invalid() -> Exception:
    from ..library_calls import LibraryCallError

    return LibraryCallError("invalid_arguments")


def _finalization_failed() -> Exception:
    from ..library_calls import LibraryCallError

    return LibraryCallError("policy_integrity_finalize_failed")


def integrity_material(store: GuardStore, _args: Mapping[str, Any]) -> dict[str, object]:
    return dict(policy_integrity_material(store) or {})


def integrity_begin(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Refresh the integrity state and, when ``sign`` asks, begin a generation.

    Answers the integrity mode and, when the store is protected and the key
    exists, the key, its id and the generation the write advances from.
    """

    now = args.get("now")
    sign = args.get("sign")
    if not isinstance(now, str) or not isinstance(sign, bool):
        raise _invalid()
    return prepare_policy_integrity_write(store, now=now, sign=sign)


def integrity_finalize(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Adopt the generation the resident advanced to."""

    next_control_state = args.get("next_control_state")
    if not isinstance(next_control_state, dict):
        raise _invalid()
    # A state that does not persist leaves the rows signed past the trusted
    # generation, so the daemon must not report the write as done.
    if not persist_policy_integrity_write(store, next_control_state):
        raise _finalization_failed()
    return {"ok": True}


def _finalize_with_lock(store: GuardStore, state: dict[str, object], deadline: float) -> bool:
    try:
        return store._finalize_policy_integrity_control_state(state, deadline=deadline) is True
    except (OSError, RuntimeError, TypeError, ValueError):
        return False


def integrity_finalize_locked(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Adopt the new generation under the lock within the caller's deadline."""

    state = args.get("next_control_state")
    if not isinstance(state, dict):
        raise _invalid()
    deadline = LIBRARY_CALL_DEADLINE.get()
    if deadline is None or time.monotonic() >= deadline or not _finalize_with_lock(store, state, deadline):
        raise _finalization_failed()
    return {"ok": True}


def _legacy_finalize(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    deadline = LIBRARY_CALL_DEADLINE.get()
    if deadline is None or time.monotonic() >= deadline:
        return {"finalized": False}
    state = args.get("next_control_state")
    finalized = state is None or (isinstance(state, dict) and _finalize_with_lock(store, state, deadline))
    return {"finalized": finalized}


POLICY_WRITE_CALLS = {
    "policy.integrity_material": cast(Any, integrity_material),
    "policy.integrity_begin": cast(Any, integrity_begin),
    "policy.integrity_finalize": cast(Any, integrity_finalize),
    "policy.integrity_finalize_locked": cast(Any, integrity_finalize_locked),
    # A previous daemon can keep its worker across an in-place package update.
    "hook.integrity_key": cast(Any, integrity_material),
    "hook.integrity_begin": cast(Any, integrity_begin),
    "hook.integrity_finalize": cast(Any, _legacy_finalize),
}

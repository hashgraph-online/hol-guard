"""Current-runtime pending probe and its exceptional schema-only repair."""

from __future__ import annotations

from typing import Any

from .store_workspace_assessment_schema import restore_missing_workspace_fix_verification_indexes

_SCHEMA_MISSING = "workspace_fix_verification_schema_missing"
_UNSUPPORTED = "workspace_fix_verification_unsupported"
SCHEMA_REPAIR_DEFERRED = object()


def pending_verification(store: Any, args: dict[str, object], *, try_only: bool = False) -> object:
    pending = store._native_store_call("workspace_fix_verification_pending", args)
    if type(pending) is not str or pending != _SCHEMA_MISSING:
        return pending
    # No verification write was dispatched. Repair only the existing schema
    # owner's absent indexes, then ask for a fresh signal exactly once.
    restored = restore_missing_workspace_fix_verification_indexes(
        guard_home=store.guard_home, store_path=store.path, try_only=try_only
    )
    if restored is None and try_only:
        return SCHEMA_REPAIR_DEFERRED
    if restored is not True:
        return False
    pending = store._native_store_call("workspace_fix_verification_pending", args)
    if type(pending) is str and pending in {_SCHEMA_MISSING, _UNSUPPORTED}:
        return False
    return pending

"""Atomic deletion adapter for command activity evidence."""

# pyright: reportAny=false, reportPrivateUsage=false

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Protocol, cast

COMMAND_ACTIVITY_DIAGNOSTICS_SCHEMA_VERSION: Final = "guard.command-activity-diagnostics.v1"


class _NativeOwner(Protocol):
    def _native_store_call(self, method: str, args: Mapping[str, object]) -> Any: ...


class StoreCommandActivityPrivacyMixin:
    def clear_command_activity_evidence(self: _NativeOwner) -> dict[str, object]:
        """Delete command evidence and derived state in one immediate transaction."""

        payload = self._native_store_call("clear_command_activity_evidence", {})
        return {"schema_version": COMMAND_ACTIVITY_DIAGNOSTICS_SCHEMA_VERSION, **cast(dict[str, object], payload)}


__all__ = (
    "COMMAND_ACTIVITY_DIAGNOSTICS_SCHEMA_VERSION",
    "StoreCommandActivityPrivacyMixin",
)

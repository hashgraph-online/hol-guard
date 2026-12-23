"""Compatibility calls for native command activity health and counts."""

# pyright: reportPrivateUsage=false, reportUnusedCallResult=false

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol


class _ConnectionOwner(Protocol):
    def _native_store_call(self, method: str, args: Mapping[str, object]) -> Any: ...


class StoreCommandActivityMixin:
    def probe_command_activity_repair(self: _ConnectionOwner, *, occurred_at: datetime) -> None:
        """Verify that the native writer can save the repair evidence."""

        self._native_store_call("probe_command_activity_repair", {"occurred_at": occurred_at.isoformat()})

    def count_command_activities(self: _ConnectionOwner) -> int:
        count = self._native_store_call("count_command_activities", {})
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise RuntimeError("native count_command_activities returned no answer")
        return count

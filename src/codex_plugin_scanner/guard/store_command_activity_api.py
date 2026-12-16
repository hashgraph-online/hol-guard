"""Feedback adapter for the local command-activity API."""

# pyright: reportAny=false, reportPrivateUsage=false, reportUnnecessaryIsInstance=false

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any, Protocol, cast

from .runtime.command_activity_api_contract import (
    COMMAND_ACTIVITY_API_SCHEMA_VERSION,
    CommandActivityFeedbackLabel,
)


class CommandActivityNotFoundError(ValueError):
    pass


class _NativeOwner(Protocol):
    def _native_store_call(self, method: str, args: Mapping[str, object]) -> Any: ...


class StoreCommandActivityApiMixin:
    def record_command_activity_feedback(
        self: _NativeOwner,
        *,
        activity_id: str,
        label: CommandActivityFeedbackLabel,
        recorded_at: datetime,
    ) -> dict[str, object]:
        if not isinstance(activity_id, str) or not activity_id:
            raise ValueError("invalid_activity_id")
        if not isinstance(cast(object, label), CommandActivityFeedbackLabel):
            raise ValueError("invalid_feedback_label")
        if recorded_at.tzinfo is None or recorded_at.utcoffset() != timedelta(0):
            raise ValueError("recorded_at_must_be_utc")
        payload = self._native_store_call(
            "record_command_activity_feedback",
            {
                "activity_id": activity_id,
                "label": label.value,
                "recorded_at": recorded_at.isoformat(),
                "schema_version": COMMAND_ACTIVITY_API_SCHEMA_VERSION,
            },
        )
        if payload.get("not_found") is True:
            raise CommandActivityNotFoundError(activity_id)
        return {"schema_version": COMMAND_ACTIVITY_API_SCHEMA_VERSION, **payload}


__all__ = (
    "CommandActivityNotFoundError",
    "StoreCommandActivityApiMixin",
)

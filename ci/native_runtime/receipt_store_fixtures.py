"""Seed native receipt rows through the Rust store in tests and CI fixtures."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.store import GuardStore


def write_native_receipt_fixture(store: GuardStore, receipt: Mapping[str, object]) -> None:
    """Send the fixture receipt as JSON text so Rust validates its own identity."""

    store._native_store_call(  # pyright: ignore[reportPrivateUsage]
        "record_native_decision_receipt",
        {
            "receipt": json.dumps(receipt, ensure_ascii=False, allow_nan=False, default=_mapping_as_object),
            "now": datetime.now(timezone.utc).isoformat(),
        },
    )


def _mapping_as_object(value: object) -> dict[str, object]:
    if isinstance(value, Mapping):
        return dict(value)
    raise TypeError("native decision receipt is not JSON data")

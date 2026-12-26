"""Historical Python call framing for cloud store regression fixtures."""

from __future__ import annotations

from codex_plugin_scanner.guard import store_receipts
from codex_plugin_scanner.guard.store import GuardStore


def list_events_after(
    store: GuardStore,
    event_id: int,
    *,
    limit: int = 100,
    event_names: tuple[str, ...] | None = None,
) -> list[dict[str, object]]:
    args: dict[str, object] = {"after_event_id": event_id}
    if event_names:
        args["event_names"] = list(event_names)
    return store._read_event_pages(args, limit, lambda last: {"after_event_id": last["event_id"]})


def list_receipts_for_command_detail_backfill(
    store: GuardStore,
    *,
    limit: int = 2000,
    days: int = 7,
    before_rowid: int | None = None,
) -> list[dict[str, object]]:
    return list(
        store._native_store_call(
            "list_receipts_for_command_detail_backfill",
            {"limit": limit, "days": days, "before_rowid": before_rowid, "now": store_receipts._now_iso()},
        )
    )

"""Bound, read-only advisory output for the list and explain CLI."""

from __future__ import annotations

import json
import sqlite3
import sys
from typing import Protocol, cast

from ..native_guard_store import GUARD_STORE_FEATURE
from ..native_runtime import native_runtime_status


class _AdvisoryStore(Protocol):
    def _native_store_call(self, method: str, args: dict[str, object]) -> object: ...
    def list_cached_advisories(self, limit: int | None = 100) -> list[dict[str, object]]: ...


_FEATURE = "guard-store-advisory-cli-read-v4"
_INVALID_PAGE = "native_advisory_cache_invalid"


def _advances(after: dict[str, object] | None, following: dict[str, object]) -> bool:
    if after is None:
        return True
    previous_time, previous_id = cast("tuple[str, int]", (after["updated_at"], after["rowid"]))
    next_time, next_id = cast("tuple[str, int]", (following["updated_at"], following["rowid"]))
    return next_time < previous_time or (next_time == previous_time and next_id > previous_id)


def read_advisory_command(
    store: _AdvisoryStore, *, advisory_id: str | None = None, min_severity: str | None = None
) -> dict[str, object]:
    status = native_runtime_status()
    capabilities = status.capabilities
    if (
        status.available
        and status.compatible
        and capabilities is not None
        and GUARD_STORE_FEATURE in capabilities.features
        and _FEATURE not in capabilities.features
    ):
        return _legacy_read(store, advisory_id=advisory_id, min_severity=min_severity)

    items: list[dict[str, object]] = []
    remaining = 100 if advisory_id is None else None
    after: dict[str, object] | None = None
    # Early Python 3.10 patch releases had no conversion limit.
    max_int_digits = sys.get_int_max_str_digits() if hasattr(sys, "get_int_max_str_digits") else 0
    # Rust decides which rows match and where each bounded page ends. The
    # client validates progress and its aggregate limit across separate
    # replies so an invalid page cannot loop or print a partial report.
    while True:
        page = store._native_store_call(
            "read_cached_advisory_cli_page_v4",
            {
                "advisory_id_json": None if advisory_id is None else json.dumps(advisory_id),
                "min_severity": min_severity,
                "limit": remaining,
                "after": after,
                "max_int_digits": max_int_digits,
                "validate_depth": min(128, max(1, sys.getrecursionlimit() // 2)),
            },
        )
        if not isinstance(page, dict):
            raise sqlite3.DatabaseError(_INVALID_PAGE)
        if set(page) == {"invalid_payload"} and isinstance(page["invalid_payload"], str):
            # Raise the same JSONDecodeError the legacy reader would for corrupt
            # stored text. A native refusal never starts another store operation.
            _ = json.loads(page["invalid_payload"])
            raise sqlite3.DatabaseError(_INVALID_PAGE)
        if set(page) != {"items", "scanned", "more", "next"}:
            raise sqlite3.DatabaseError(_INVALID_PAGE)
        records, scanned, more, following = (page[key] for key in ("items", "scanned", "more", "next"))
        if (
            not isinstance(records, list)
            or type(scanned) is not int
            or scanned < len(records)
            or (remaining is not None and scanned > remaining)
            or type(more) is not bool
            or (not more and following is not None)
            or (
                more
                and (
                    scanned == 0
                    or not isinstance(following, dict)
                    or set(following) != {"rowid", "updated_at"}
                    or type(following["rowid"]) is not int
                    or not isinstance(following["updated_at"], str)
                    or not _advances(after, following)
                )
            )
        ):
            raise sqlite3.DatabaseError(_INVALID_PAGE)
        lookup_selected = False
        for record in records:
            if not isinstance(record, list) or not all(isinstance(value, str) for value in record):
                raise sqlite3.DatabaseError(_INVALID_PAGE)
            values = cast("list[str]", record)
            if len(values) == 1:
                # Validate the active decoder's stack budget for deep rows
                # Rust already rejected from the report. Do not select here.
                _ = json.loads(values[0])
                continue
            if len(values) != 3 or (advisory_id is not None and lookup_selected):
                raise sqlite3.DatabaseError(_INVALID_PAGE)
            key, timestamp, payload = values
            item: object = json.loads(payload)
            if not isinstance(item, dict):
                raise sqlite3.DatabaseError(_INVALID_PAGE)
            lookup_selected = True
            if advisory_id is None or not items:
                items.append({"cache_key": key, "updated_at": timestamp, **cast("dict[str, object]", item)})
        if not more:
            break
        if remaining is not None:
            remaining -= scanned
            if remaining <= 0:
                raise sqlite3.DatabaseError(_INVALID_PAGE)
        after = cast("dict[str, object]", following)
    return _result(items, advisory_id)


def _result(items: list[dict[str, object]], advisory_id: str | None) -> dict[str, object]:
    if advisory_id is None:
        return {"items": items}
    return items[0] if items else {"error": f"advisory {advisory_id!r} not found"}


def _legacy_read(store: _AdvisoryStore, *, advisory_id: str | None, min_severity: str | None) -> dict[str, object]:
    """Preserve the established behavior with a positively identified older runtime."""
    from ..models import SEVERITY_RANK

    if advisory_id is not None:
        items = store.list_cached_advisories(limit=None)
        match = next(
            (item for item in items if item.get("advisory_id") == advisory_id or item.get("id") == advisory_id), None
        )
        return _result([match] if match else [], advisory_id)
    items = store.list_cached_advisories()
    if min_severity and min_severity in SEVERITY_RANK:
        minimum = SEVERITY_RANK[min_severity]
        items = [item for item in items if SEVERITY_RANK.get(str(item.get("severity", "")).lower(), -1) >= minimum]
    return _result(items, None)

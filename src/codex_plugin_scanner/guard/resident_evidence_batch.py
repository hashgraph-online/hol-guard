"""Decode aggregate diagnostics from a resident evidence batch."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import suppress

_DRAIN_SCHEMA = "guard-hook-direct-evidence-batch.v1"


def decode_counts(value: object) -> tuple[int, int, int] | None:
    if isinstance(value, dict):
        pages, records, failures = (value.get(field) for field in ("pages", "records", "failures"))
        if type(pages) is int and type(records) is int and type(failures) is int and min(pages, records, failures) >= 0:
            return pages, records, failures
    return None


def decode_observation(
    value: object,
) -> tuple[tuple[int, int, int], tuple[str, int, int, int] | None, bool | None] | None:
    """Read the delta and optional cursor from the resident's observation."""
    if not isinstance(value, dict):
        return None
    delta = decode_counts(value.get("delta"))
    quiesced = value.get("quiesced")
    if delta is None or (quiesced is not None and type(quiesced) is not bool):
        return None
    cursor = value.get("cursor")
    if cursor is None:
        return delta, None, quiesced
    if not isinstance(cursor, dict) or not isinstance(epoch := cursor.get("epoch"), str):
        return None
    totals = decode_counts(cursor.get("totals"))
    return (delta, (epoch, *totals), quiesced) if totals is not None else None


def decode_batch(
    output: bytes | None,
    on_store_fatal: Callable[[str, dict[str, object], object], object] | None = None,
) -> tuple[int, int, bool, bool] | None:
    """Read the resident's aggregate commit diagnostics."""

    if not output:
        return None
    try:
        page = json.loads(output)
    except (TypeError, ValueError):
        return None
    if not isinstance(page, dict) or page.get("schema") != _DRAIN_SCHEMA:
        return None
    record_count = page.get("record_count")
    pages = page.get("pages")
    more = page.get("more")
    failed = page.get("failed")
    epoch = page.get("epoch")
    if (
        not isinstance(record_count, int)
        or isinstance(record_count, bool)
        or record_count < 0
        or not isinstance(pages, int)
        or isinstance(pages, bool)
        or pages < 0
        or not isinstance(more, bool)
        or not isinstance(failed, bool)
        or not isinstance(epoch, str)
        or not epoch
    ):
        return None
    fatal = page.get("store_fatal")
    if on_store_fatal is not None and isinstance(fatal, dict):
        with suppress(Exception):
            on_store_fatal(epoch, fatal, page.get("store_fatal_repair"))
    return pages, record_count, more, failed

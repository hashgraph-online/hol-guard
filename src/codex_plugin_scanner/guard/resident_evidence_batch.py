"""Decode aggregate diagnostics from a resident evidence batch."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import suppress

_DRAIN_SCHEMA = "guard-hook-direct-evidence-batch.v1"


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

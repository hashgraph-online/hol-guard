"""Schema-only transport projection for the resident evidence drain."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
from .native_execution import _matches_variant

_WIRE = EVIDENCE_DELIVERY["wire"]


def _decode_batch(output: bytes | None) -> tuple[int, int, bool, bool, dict[str, object]] | None:
    if not output:
        return None
    try:
        page = json.loads(output)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(page, dict) or not _matches_variant(page, _WIRE["page"], extensible=True):
        return None
    return page["pages"], page["record_count"], page["more"], page["failed"], page


class _DrainHost(Protocol):
    @property
    def guard_home(self) -> Path: ...

    @property
    def policy_snapshot_publisher(self) -> object: ...

    @property
    def activity_writer(self) -> object | None: ...

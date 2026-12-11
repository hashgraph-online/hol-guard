"""Read-only snapshot of the resident's direct-hook diagnostic counts.

The native resident counts and projects the outcomes. The evidence drain
stores the latest projection for route diagnostics readers.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Mapping
from typing import Final, TypeGuard

ROUTE_HARNESS_SLOTS: Final = (
    "codex",
    "claude-code",
    "cursor",
    "copilot",
    "kimi",
    "devin",
    "zcode",
    "openclaw",
    "hermes",
    "cline",
    "opencode",
    "grok",
    "pi",
    "omp",
    "muse",
    "qoder",
    "other",
)
_MAX_OUTCOMES: Final = 64
_OUTCOME_CODE: Final = re.compile(r"[a-z_]{1,64}")
_NATIVE_COUNTER_SCHEMA: Final = "guard-hook-direct-route-counters.v1"


def decode_route_counters(value: object) -> dict[str, dict[str, int]] | None:
    """Decode an unversioned drain page from an older resident."""

    if not isinstance(value, Mapping):
        return None
    by_harness = value.get("by_harness")
    if not isinstance(by_harness, Mapping):
        return None
    decoded: dict[str, dict[str, int]] = {}
    for harness, outcomes in by_harness.items():
        if harness not in ROUTE_HARNESS_SLOTS or not isinstance(outcomes, Mapping) or len(outcomes) > _MAX_OUTCOMES:
            return None
        counts: dict[str, int] = {}
        for code, count in outcomes.items():
            if not isinstance(code, str) or _OUTCOME_CODE.fullmatch(code) is None:
                return None
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                return None
            counts[code] = count
        decoded[harness] = counts
    return decoded


def _native_counter_map(value: object) -> TypeGuard[dict[str, dict[str, int]]]:
    if not isinstance(value, dict):
        return False
    for harness, outcomes in value.items():
        if not isinstance(harness, str) or not isinstance(outcomes, dict):
            return False
        if any(not isinstance(code, str) or type(count) is not int or count < 0 for code, count in outcomes.items()):
            return False
    return True


class ResidentRouteCounterSnapshot:
    """Keep native resident counters available to existing diagnostics readers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._resident: tuple[str, dict[str, dict[str, int]]] | None = None

    def observe_page(self, epoch: object, counters: object) -> None:
        if not isinstance(epoch, str) or not epoch:
            return
        if isinstance(counters, Mapping) and "schema" in counters:
            if counters["schema"] != _NATIVE_COUNTER_SCHEMA:
                return
            # Rust owns the harness and outcome vocabulary. Check the transport
            # shape before retaining the map for diagnostic readers.
            by_harness = counters.get("by_harness")
            if not _native_counter_map(by_harness):
                return
            decoded = by_harness
        else:
            decoded = decode_route_counters(counters)
            if decoded is None:
                return
        with self._lock:
            self._resident = (epoch, decoded)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            epoch, resident = self._resident if self._resident is not None else (None, {})
        return {"epoch": epoch, "resident": resident}


__all__ = [
    "ROUTE_HARNESS_SLOTS",
    "ResidentRouteCounterSnapshot",
    "decode_route_counters",
]

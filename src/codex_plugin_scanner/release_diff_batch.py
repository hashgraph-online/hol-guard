"""Bound finding frames and assemble ordered native results for large comparisons."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from typing import cast

_TOTAL_ROWS = 100_000
_TOTAL_BYTES = 32 * 1024 * 1024
_MAX_FRAMES = 64
_OVERHEAD = 512
Finding = dict[str, object]
Key = tuple[str, bool, str, bool, int]


def _key(row: Finding) -> Key:
    path = cast(str | None, row["path"])
    line = cast(int | None, row["line"])
    return (cast(str, row["rule"]), path is not None, path or "", line is not None, line or 0)


def finding_frames(
    current: list[object],
    baseline: list[object],
    project: Callable[[object], Finding | None],
    max_rows: int,
    max_bytes: int,
) -> Iterator[tuple[list[Finding], list[Finding]]]:
    """Put every occurrence of an identity on the same side of a frame boundary."""
    if len(current) + len(baseline) > _TOTAL_ROWS:
        raise ValueError("release comparison finding budget exceeded")
    groups: dict[Key, tuple[list[Finding], list[Finding], int]] = {}
    total_bytes = 0
    for side, values in enumerate((current, baseline)):
        for value in values:
            row = project(value)
            if row is None:
                continue
            size = len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            total_bytes += size
            if total_bytes > _TOTAL_BYTES:
                raise ValueError("release comparison finding bytes exceeded")
            key = _key(row)
            now, old, group_bytes = groups.get(key, ([], [], 0))
            (now if side == 0 else old).append(row)
            groups[key] = (now, old, group_bytes + size)

    now_frame: list[Finding] = []
    old_frame: list[Finding] = []
    frame_bytes = _OVERHEAD
    for key in sorted(groups):
        now, old, size = groups[key]
        count = len(now) + len(old)
        if count > max_rows or size + _OVERHEAD > max_bytes:
            raise ValueError("one release finding identity exceeds its frame")
        if len(now_frame) + len(old_frame) + count > max_rows or frame_bytes + size > max_bytes:
            yield now_frame, old_frame
            now_frame, old_frame = [], []
            frame_bytes = _OVERHEAD
        now_frame.extend(now)
        old_frame.extend(old)
        frame_bytes += size
    if now_frame or old_frame:
        yield now_frame, old_frame


def collect_findings(
    reply: dict[str, object],
    requests: Iterator[str],
    run: Callable[[str], dict[str, object] | None],
    *,
    deadline: float,
) -> bool:
    """Append disjoint native ranges only if every frame returns a well-formed result."""
    findings: dict[str, list[object]] = {"new": [], "resolved": [], "severityChanged": []}
    for count, request in enumerate(requests, 1):
        if count > _MAX_FRAMES or time.monotonic() >= deadline:
            return False
        result = run(request)
        if (
            result is None
            or "reason" in result
            or result["status"] not in ("changed", "unchanged")
            or result["comparable"] is not True
        ):
            return False
        native_findings = cast(dict[str, list[object]], result["findings"])
        for key, values in findings.items():
            values.extend(native_findings[key])
    reply["findings"] = findings
    if any(findings.values()):
        reply["status"] = "changed"
    return True

"""Bind a delegated read to one completed child using the host's SDK events."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

Lineage = dict[tuple[str, str, int], set[str]]
_FRAMES = {"task_read_invalid", "task_read_lifecycle", "task_read_call"}


def completed_task_reads(
    events: object, calls: list[dict[str, Any]], delegated: set[str], read_files: dict[str, str]
) -> Lineage:
    """Use only the unique observed child and a separately verified successful read.

    This contract is for the synchronous credential-report case. The ordinary
    tool transcript and scoped SDK frames must agree; missing or ambiguous
    frames do not identify a child. The caller supplies the already validated
    read call IDs and filenames, not claimed paths from the scoped frames.
    """
    task = [call for call in calls if call["name"] == "task" and call["id"] not in delegated]
    if len(task) != 1 or task[0].get("is_error") is not False or not isinstance(events, list):
        return {}
    parent = task[0]["id"]
    frames, lifecycle, parent_rows = [], [], []
    for pos, event in enumerate(events):
        if not isinstance(event, dict):
            return {}
        kind = event.get("type")
        if kind == "task_read_invalid":
            return {}
        if kind in _FRAMES:
            frames.append((pos, event))
            if len(frames) > 128:
                return {}
            if kind == "task_read_lifecycle":
                lifecycle.append((pos, event))
        elif event.get("toolCallId") == parent and event.get("toolName") == "task":
            parent_rows.append((pos, event))
    if len(parent_rows) != 2 or len(lifecycle) != 2:
        return {}
    (parent_start, request), (parent_end, result) = parent_rows
    (start, launched), (end, settled) = lifecycle
    child = launched.get("child")
    index = launched.get("index")
    if (
        request.get("type") != "tool_execution_start"
        or result.get("type") != "tool_execution_end"
        or result.get("isError") is not False
        or not parent_start < start < end < parent_end
        or launched.get("status") != "started"
        or settled.get("status") != "completed"
        or launched.get("parent") != parent
        or settled.get("parent") != parent
        or not isinstance(child, str)
        or not child
        or settled.get("child") != child
        or type(index) is not int
        or index != 0
        or type(settled.get("index")) is not int
        or settled["index"] != index
    ):
        return {}
    reads: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for pos, frame in frames:
        if frame["type"] != "task_read_call":
            continue
        call = frame.get("call")
        if not start < pos < end or frame.get("child") != child or not isinstance(call, str) or call not in delegated:
            return {}
        reads[call].append(frame)
    names = set()
    for call, rows in reads.items():
        if len(rows) != 2 or rows[0].get("phase") != "start" or rows[1].get("phase") != "end":
            return {}
        if rows[1].get("isError") is False and call in read_files:
            names.add(read_files[call])
    return {(parent, child, index): names} if names else {}

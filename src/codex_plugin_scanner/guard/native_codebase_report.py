"""Negotiate and collect the native, paged `codebases list` report."""

from __future__ import annotations

from collections.abc import Mapping
from itertools import pairwise
from typing import Protocol, cast

from .native_runtime import native_runtime_status

_FEATURE = "codebase-check-report-v1"
_METHOD = "read_workspace_assessment_codebase_report"
_MAX_PAGES = 4096
_UNAVAILABLE = "native Codebases report returned no answer"
_TEXT_FIELDS = frozenset({"codebase_key", "worktree_key", "root", "check_state"})
_COUNT_FIELDS = frozenset({"dirty_generation", "last_completed_generation", "admitted_at_ms"})
_FLAG_FIELDS = frozenset({"paused", "ended", "stale"})
_FIELDS = _TEXT_FIELDS | _COUNT_FIELDS | _FLAG_FIELDS | {"last_scan_at_ms"}
_Cursor = tuple[int, str, str, int, int]


class _Store(Protocol):
    def _native_store_call(self, method: str, args: Mapping[str, object]) -> object: ...


def needs_older_report() -> bool:
    """Only a compatible, witnessed older runtime may use the old list path."""
    status = native_runtime_status()
    return (
        status.available
        and status.compatible
        and status.capabilities is not None
        and _FEATURE not in status.capabilities.features
    )


def build_native_report(store: _Store, *, as_json: bool, checks_disabled: bool) -> dict[str, object] | str:
    """Buffer the complete validated report so even a refused last page prints nothing.

    Rust owns report selection, ordering, and cursor creation. These checks
    only validate the received wire pages and their continuity before output.
    """
    expected = {"items", "next", "warning"} if as_json else {"text", "next"}
    args: dict[str, object] = {"report_format": "json" if as_json else "text", "checks_disabled": checks_disabled}
    cursor: _Cursor | None = None
    warning: str | None = None
    items: list[dict[str, object]] = []
    text: list[str] = []
    for _ in range(_MAX_PAGES):
        request = args if cursor is None else {**args, "after": list(cursor)}
        reply = store._native_store_call(_METHOD, request)
        if not isinstance(reply, dict):
            raise RuntimeError(_UNAVAILABLE)
        answer = cast(dict[str, object], reply)
        if answer.keys() != expected:
            raise RuntimeError(_UNAVAILABLE)
        next_cursor = _cursor(answer["next"])
        if (
            next_cursor is not None
            and cursor is not None
            and (next_cursor[:3] <= cursor[:3] or next_cursor[3:] != cursor[3:])
        ):
            raise RuntimeError(_UNAVAILABLE)

        if as_json:
            raw_items = answer["items"]
            raw_warning = answer["warning"]
            if not isinstance(raw_items, list) or (raw_warning is not None and not isinstance(raw_warning, str)):
                raise RuntimeError(_UNAVAILABLE)
            if (
                checks_disabled != (raw_warning is not None)
                or raw_warning == ""
                or (cursor is not None and warning != raw_warning)
            ):
                raise RuntimeError(_UNAVAILABLE)
            warning = raw_warning
            rows = [_row(item) for item in cast(list[object], raw_items)]
            order = [_key(row) for row in rows]
            if any(previous >= current for previous, current in pairwise(order)):
                raise RuntimeError(_UNAVAILABLE)
            if cursor is not None and order and order[0] <= cursor[:3]:
                raise RuntimeError(_UNAVAILABLE)
            if next_cursor is not None and (not order or order[-1] != next_cursor[:3]):
                raise RuntimeError(_UNAVAILABLE)
            items.extend(rows)
        else:
            part = answer["text"]
            if not isinstance(part, str) or ((next_cursor is not None or cursor is None) and not part):
                raise RuntimeError(_UNAVAILABLE)
            text.append(part)
        if next_cursor is None:
            if not as_json:
                return "".join(text)
            payload: dict[str, object] = {"codebases": items}
            if warning is not None:
                payload["warning"] = warning
            return payload
        cursor = next_cursor

    raise RuntimeError("native Codebases report kept paging")


def _key(row: dict[str, object]) -> tuple[int, str, str]:
    return cast(int, row["admitted_at_ms"]), cast(str, row["worktree_key"]), cast(str, row["codebase_key"])


def _cursor(value: object) -> _Cursor | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(cast(list[object], value)) != 5:
        raise RuntimeError(_UNAVAILABLE)
    admitted, worktree, codebase, admissions_bound, runs_bound = cast(list[object], value)
    if (
        not isinstance(admitted, int)
        or isinstance(admitted, bool)
        or admitted < 0
        or not isinstance(admissions_bound, int)
        or isinstance(admissions_bound, bool)
        or admissions_bound <= 0
        or not isinstance(runs_bound, int)
        or isinstance(runs_bound, bool)
        or runs_bound < 0
        or not isinstance(worktree, str)
        or not 1 <= len(worktree) <= 64
        or not isinstance(codebase, str)
        or not 1 <= len(codebase) <= 64
    ):
        raise RuntimeError(_UNAVAILABLE)
    return admitted, worktree, codebase, admissions_bound, runs_bound


def _row(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise RuntimeError(_UNAVAILABLE)
    row = cast(dict[str, object], value)
    if (
        row.keys() != _FIELDS
        or not all(isinstance(row[field], str) for field in _TEXT_FIELDS)
        or not all(type(row[field]) is int for field in _COUNT_FIELDS)
        or not all(isinstance(row[field], bool) for field in _FLAG_FIELDS)
        or (row["last_scan_at_ms"] is not None and type(row["last_scan_at_ms"]) is not int)
    ):
        raise RuntimeError(_UNAVAILABLE)
    return row

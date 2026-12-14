"""Bound one scanner report location batch to the verified native helper."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import NamedTuple

from .guard.mdm.runtime_request import runtime_answer

_SCHEMA = "guard.scanner-action-report-locations.v1"
_FEATURE = "native-scanner-action-report-locations-v1"
_COMMAND = "scanner-action-report-locations"
_MAX_LOCATIONS = 8192
_MAX_WIRE = 1024 * 1024


class ProjectedLocation(NamedTuple):
    relative: str | None
    uri: str | None


class NativeActionReportError(RuntimeError):
    """A selected helper could not produce a trustworthy report projection."""


def _facts(value: str, root: PurePath) -> dict[str, object]:
    path = type(root)(value)
    return {
        "parts": path.parts,
        "folded": tuple(part.lower() for part in path.parts) if isinstance(root, PureWindowsPath) else None,
        "absolute": path.is_absolute(),
        "windows_anchored": bool(PureWindowsPath(value).anchor),
    }


def _relative_or_none(value: object) -> bool:
    if not isinstance(value, str):
        return value is None
    path = PurePosixPath(value)
    return bool(value) and not path.anchor and ".." not in path.parts and path.as_posix() == value


def native_locations(
    values: Iterable[str | None],
    root: PurePath,
    *,
    uri_prefix: tuple[str, ...] = (),
    include_uri: bool = False,
) -> dict[str | None, ProjectedLocation] | None:
    """Return None only for explicit input compatibility or no selected helper."""
    unique = tuple(dict.fromkeys(values))
    if not unique:
        return {}
    if ".." in uri_prefix:
        return None
    # Detect explicitly unsupported path data before any batch is dispatched.
    try:
        for part in (*root.parts, *uri_prefix):
            part.encode("utf-8")
        for item in unique:
            if item is not None:
                item.encode("utf-8")
    except UnicodeEncodeError:
        return None

    deadline = time.monotonic() + 5.0
    selected = False

    def select() -> None:
        nonlocal selected
        selected = True

    def project(batch: tuple[str | None, ...]) -> dict[str | None, ProjectedLocation] | None:
        try:
            result = _native_batch(batch, root, uri_prefix, include_uri, deadline, select)
        except _BatchLimitError as error:
            if len(batch) == 1:
                raise NativeActionReportError(str(error)) from None
            midway = len(batch) // 2
            left = project(batch[:midway])
            right = project(batch[midway:])
            if left is None or right is None:
                raise NativeActionReportError("Native scanner report locations were unavailable.") from None
            left.update(right)
            return left
        if result is None and selected:
            raise NativeActionReportError("Native scanner report locations were unavailable.")
        return result

    converted: dict[str | None, ProjectedLocation] = {}
    for offset in range(0, len(unique), _MAX_LOCATIONS):
        result = project(unique[offset : offset + _MAX_LOCATIONS])
        if result is None:
            return None
        converted.update(result)
    return converted


class _BatchLimitError(Exception):
    """Retry a bounded request as two smaller groups."""


def _native_batch(
    unique: tuple[str | None, ...],
    root: PurePath,
    uri_prefix: tuple[str, ...],
    include_uri: bool,
    deadline: float,
    select: Callable[[], None],
) -> dict[str | None, ProjectedLocation] | None:
    def request() -> str | None:
        # Python's path tokens already capture host lexical rules. Preserve
        # uncommon surrogate-escaped filenames via the compatibility adapter.
        select()
        payload = {
            "schema": _SCHEMA,
            "root": {
                "parts": root.parts,
                "absolute": root.is_absolute(),
                "folded": (
                    tuple(part.lower() for part in root.parts) if isinstance(root, PureWindowsPath) else None
                ),
            },
            "paths": [_facts(value, root) if value else None for value in unique],
            "uri_prefix": uri_prefix,
            "include_uri": include_uri,
        }
        chunks: list[str] = []
        size = 0
        for chunk in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(payload):
            size += len(chunk.encode("utf-8"))
            if size > _MAX_WIRE:
                raise _BatchLimitError("Native scanner report locations exceeded the input limit.")
            chunks.append(chunk)
        return "".join(chunks)

    try:
        answer = runtime_answer(
            _FEATURE,
            _COMMAND,
            request,
            output_limit=_MAX_WIRE + 1,
            deadline=deadline,
            on_dispatch=select,
        )
    except RecursionError:
        raise NativeActionReportError("Native scanner report locations were unavailable.") from None
    if answer is None:
        return None
    if answer == {"schema": _SCHEMA, "result": "limit"}:
        raise _BatchLimitError("Native scanner report locations exceeded the output limit.")
    if answer.get("schema") != _SCHEMA or answer.get("result") != "locations":
        raise NativeActionReportError("Native scanner report locations were unavailable.")
    rows = answer.get("locations")
    if not isinstance(rows, list) or len(rows) != len(unique):
        raise NativeActionReportError("Native scanner report location count was invalid.")
    converted: dict[str | None, ProjectedLocation] = {}
    for value, row in zip(unique, rows, strict=True):
        if not isinstance(row, dict) or row.keys() != {"relative", "uri"}:
            raise NativeActionReportError("Native scanner report location was invalid.")
        relative: object = row["relative"]
        uri: object = row["uri"]
        if not (isinstance(relative, str) or relative is None) or not _relative_or_none(relative):
            raise NativeActionReportError("Native scanner report returned a non-portable location.")
        if include_uri and relative is not None:
            if not isinstance(uri, str) or not _relative_or_none(uri) or not uri.isascii():
                raise NativeActionReportError("Native scanner report returned a non-portable URI.")
        elif uri is not None:
            raise NativeActionReportError("Native scanner report returned an unexpected URI.")
        if uri is not None and not isinstance(uri, str):
            raise NativeActionReportError("Native scanner report URI was invalid.")
        converted[value] = ProjectedLocation(relative, uri)
    return converted

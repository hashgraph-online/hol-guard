"""Bound one scanner report location batch to the verified native helper."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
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
    """Return None for pre-dispatch compatibility or an explicit native limit."""
    unique: dict[str | None, None] = {}
    for value in values:
        unique[value] = None
        if len(unique) > _MAX_LOCATIONS:
            return None
    if not unique:
        return {}
    if ".." in uri_prefix:
        return None
    deadline = time.monotonic() + 5.0
    dispatched = False

    def on_dispatch() -> None:
        nonlocal dispatched
        dispatched = True

    def request() -> str | None:
        # Python's path tokens already capture host lexical rules. Preserve
        # uncommon surrogate-escaped filenames via the compatibility adapter.
        try:
            value = json.dumps(
                {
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
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            return value if len(value.encode("utf-8")) <= _MAX_WIRE else None
        except UnicodeEncodeError:
            return None

    answer = runtime_answer(
        _FEATURE,
        _COMMAND,
        request,
        output_limit=_MAX_WIRE + 1,
        deadline=deadline,
        on_dispatch=on_dispatch,
    )
    if answer is None and not dispatched:
        return None
    if answer == {"schema": _SCHEMA, "result": "limit"}:
        return None
    if answer is None or answer.get("schema") != _SCHEMA or answer.get("result") != "locations":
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

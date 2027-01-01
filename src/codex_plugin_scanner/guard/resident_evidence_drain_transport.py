"""Schema-only transport projection for the resident evidence drain."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol

from .contracts.evidence import EVIDENCE_DELIVERY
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


def _project_fields(
    layout: dict[str, Any], features: frozenset[str], flags: set[str], values: dict[str, object]
) -> tuple[dict[str, Any], set[str]]:
    """Bind the packaged field layout without treating peer labels as host flags."""
    flags.update(name for name, feature in layout["capabilities"].items() if feature in features)

    def matches(terms: list[str]) -> bool:
        return all((term.removeprefix("!") in flags) != term.startswith("!") for term in terms)

    for name, terms in layout["flags"]:
        if matches(terms):
            flags.add(name)
    result: dict[str, Any] = {}
    for terms, path, source in layout["fields"]:
        if not matches(terms):
            continue
        target = result
        *parents, field = path.split(".")
        for parent in parents:
            target = target[parent]
        if isinstance(source, dict):
            target[field] = {key: values[name] for key, name in source.items()}
        else:
            target[field] = values[source]
    return result, flags


class _DrainHost(Protocol):
    @property
    def guard_home(self) -> Path: ...

    @property
    def policy_snapshot_publisher(self) -> object: ...

    @property
    def activity_writer(self) -> object | None: ...

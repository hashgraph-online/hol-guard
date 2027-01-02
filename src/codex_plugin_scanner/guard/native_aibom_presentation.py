"""Bounded native report presentation, independent of the selected resident."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterator
from typing import TYPE_CHECKING, cast

from .mdm.runtime_request import runtime_answer

if TYPE_CHECKING:
    from .inventory_contract import GuardAgentInventorySnapshot

_FEATURE = "native-aibom-report-display-v1"
_SCHEMA = "guard.aibom-report-display.v1"
_LIMIT = 512 * 1024
_FIELDS = ("rawValuesIncluded", "redactedFields", "symlinkItems", "snapshots")


class NativeAibomPresentationError(RuntimeError):
    """Native display could not produce a complete bound report."""


def _wire(operation: dict[str, object]) -> str:
    return json.dumps({"schema": _SCHEMA, "operation": operation}, ensure_ascii=True, separators=(",", ":"))


def project_display(operation: dict[str, object]) -> dict[str, object]:
    try:
        raw = _wire(operation)
        if len(raw) > _LIMIT:
            raise NativeAibomPresentationError("native_aibom_report_display_too_large")
        reply = runtime_answer(
            _FEATURE,
            "aibom-report-display",
            raw,
            deadline=time.monotonic() + 25.0,
            status_timeout_seconds=20.0,
            output_limit=2 * 1024 * 1024,
            allow_bundled_helper=True,
            bounded_input=True,
            reject_duplicate_reply_keys=True,
        )
    except NativeAibomPresentationError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        raise NativeAibomPresentationError("native_aibom_report_display_unavailable") from error
    if (
        reply is None
        or set(reply) != {"schema", "request_sha256", "result"}
        or reply["schema"] != _SCHEMA
        or reply["request_sha256"] != hashlib.sha256(raw.encode("ascii")).hexdigest()
        or not isinstance(reply["result"], dict)
    ):
        raise NativeAibomPresentationError("native_aibom_report_display_unavailable")
    return cast(dict[str, object], reply["result"])


def _observations(snapshots: tuple[GuardAgentInventorySnapshot, ...]) -> Iterator[dict[str, object]]:
    for snapshot in snapshots:
        report = snapshot.redaction_report
        fields = report.get("redactedFields")
        start: dict[str, object] | None = {
            "raw_values_included": report.get("rawSecretsIncluded") is True,
            "field_names": [str(field) for field in fields] if isinstance(fields, (list, tuple)) else [],
        }
        items: list[list[bool]] = []
        for item in snapshot.items:
            metadata = item.metadata if isinstance(item.metadata, dict) else {}
            links = metadata.get("sourceLinks")
            items.append([isinstance(metadata.get("sourceOfTruth"), dict), isinstance(links, list) and bool(links)])
            if len(items) == 2048:
                yield {"snapshot": start, "items": items}
                start, items = None, []
        if start is not None or items:
            yield {"snapshot": start, "items": items}


def _nonnegative_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _redaction_batch(state: dict[str, object] | None, observations: list[dict[str, object]]) -> dict[str, object]:
    result = project_display({"kind": "redaction", "state": state, "observations": observations})
    if (
        set(result) != set(_FIELDS)
        or type(result["rawValuesIncluded"]) is not bool
        or not isinstance(fields := result["redactedFields"], list)
        or not all(isinstance(field, str) for field in fields)
        or fields != sorted(set(fields))
        or any(not _nonnegative_int(result[key]) for key in ("symlinkItems", "snapshots"))
    ):
        raise NativeAibomPresentationError("native_aibom_report_display_invalid_result")
    return {key: result[key] for key in _FIELDS}


def aggregate_redaction_report(snapshots: tuple[GuardAgentInventorySnapshot, ...]) -> dict[str, object]:
    state: dict[str, object] | None = None
    batch: list[dict[str, object]] = []
    for observation in _observations(snapshots):
        candidate = [*batch, observation]
        if batch and len(_wire({"kind": "redaction", "state": state, "observations": candidate})) > _LIMIT // 2:
            state = _redaction_batch(state, batch)
            batch = [observation]
        else:
            batch = candidate
    return _redaction_batch(state, batch) if batch or state is None else state


def markdown_frame(layer: dict[str, object], trust: dict[str, object]) -> tuple[str, str]:
    reply = project_display({"kind": "frame", "layer": layer, "trust": trust})
    if (
        set(reply) != {"header", "footer"}
        or not isinstance(reply["header"], str)
        or not isinstance(reply["footer"], str)
    ):
        raise NativeAibomPresentationError("native_aibom_report_display_invalid_result")
    return reply["header"], reply["footer"]


def markdown_page(page: dict[str, object]) -> str:
    if "cell_fragment" in page:
        operation = {"kind": "fragment", "cell": page["cell_fragment"]}
    else:
        operation = {"kind": "rows", "rows": page["markdown_rows"]}
    reply = project_display(operation)
    if set(reply) != {"body"} or not isinstance(reply["body"], str):
        raise NativeAibomPresentationError("native_aibom_report_display_invalid_result")
    return reply["body"]

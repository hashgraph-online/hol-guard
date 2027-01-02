"""Typed client for the native AIBOM report summaries; no Python counting."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

from . import native_execution
from .native_context import _canonical_request_sha256, _resolve_digest_home, ensure_resident_prerequisite
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

if TYPE_CHECKING:
    from .inventory_contract import GuardAgentInventorySnapshot
    from .native_runtime_values import NativeRuntimeIdentity, NativeRuntimeStatus

_FEATURE = "aibom-report-summaries-v1"
_PRESENTATION_FEATURE = "aibom-report-presentation-v1"
_REQUEST_SCHEMA = "guard-aibom-report-summaries-request.v1"
_RESULT_SCHEMA = "guard-aibom-report-summaries-result.v1"
_RESULT_KEYS = frozenset({"schema", "request_id", "request_sha256", "status", "code", "payload"})
_PAYLOAD_KEYS = ("layer_summary", "trust", "drift")
# The resident accepts a canonical request up to 4 MiB; the wire envelope
# carries the same material plus framing, so leave room for both -- and no more
# than the transport will frame. Twice the op's bound is past that ceiling, so
# a request between the two was refused as a broken runtime rather than as one
# that asked for too much.
_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_MAX_WIRE_BYTES = 6 * 1024 * 1024 - 64 * 1024
# Typical pages leave substantial room for escaped JSON response data.
_MARKDOWN_PAGE_BYTES = 256 * 1024
_MARKDOWN_CELL_CHARS = 16 * 1024


class NativeAibomSummariesError(RuntimeError):
    """The native owner could not supply complete, request-bound summaries."""


def report_summaries(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    *,
    generated_at: str,
    guard_home: Path | None = None,
    timeout_seconds: float = 10.0,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    """Return the resident's ``(layer_summary, trust, drift)`` for one report.

    The counts decide what an operator is told about drift, trust coverage and
    high-risk artifacts, so there is one place that produces them. Every
    outcome other than a well-formed, request-bound ``ok`` reply raises
    ``NativeAibomSummariesError``; no caller recomputes a summary locally.
    """

    answer = _report(snapshots, generated_at, guard_home, timeout_seconds)
    return answer.layer, answer.trust, answer.drift


@dataclass(frozen=True, slots=True)
class ReportProjection:
    layer: dict[str, object]
    trust: dict[str, object]
    drift: dict[str, object]
    redaction_report: dict[str, object]
    markdown: str | None


def project_report(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    *,
    generated_at: str,
    guard_home: Path,
    markdown_rows: list[dict[str, object]] | None = None,
) -> ReportProjection:
    """Render the read-only report through native presentation only."""
    facts: dict[str, object] = {
        "redaction": [_redaction_row(snapshot) for snapshot in snapshots],
        # The first call carries summaries and redaction facts only. Display rows travel on separate bounded pages.
        "markdown_rows": None if markdown_rows is None else [],
        "rows_only": False,
    }
    answer = _report(snapshots, generated_at, guard_home, 10.0, presentation=facts)
    layer, trust, drift = answer.layer, answer.trust, answer.drift
    if answer.presentation is not None:
        markdown = None
        if markdown_rows is not None:
            frame = answer.presentation["markdown"]
            pages = _render_markdown_pages(markdown_rows, generated_at, guard_home, answer.runtime)
            markdown = "".join((frame["header"], *pages, frame["footer"]))
        return ReportProjection(layer, trust, drift, answer.presentation["redaction_report"], markdown)

    # The selected resident may already have supplied the v1 summaries.
    # Render those exact passive facts with the verified native display owner,
    # without restarting the resident or replaying report semantics in Python.
    from .native_aibom_presentation import (
        NativeAibomPresentationError,
        aggregate_redaction_report,
        markdown_frame,
        markdown_page,
    )

    try:
        report = aggregate_redaction_report(snapshots)
        markdown = None
        if markdown_rows is not None:
            header, footer = markdown_frame(layer, trust)
            markdown = "".join((header, *(markdown_page(page) for page in _markdown_pages(markdown_rows)), footer))
        return ReportProjection(layer, trust, drift, report, markdown)
    except NativeAibomPresentationError as error:
        raise NativeAibomSummariesError("native_aibom_report_presentation_unavailable") from error


class _MarkdownRow(TypedDict):
    cells: list[str]
    present: bool


def _cell_fragments(text: str) -> Iterator[tuple[str, bool, bool]]:
    """Divide a cell without cutting a CRLF pair; Rust interprets its line breaks."""
    begin = 0
    while begin < len(text):
        end = min(begin + _MARKDOWN_CELL_CHARS, len(text))
        if text[end - 1 : end + 1] == "\r\n":
            end += 1
        yield text[begin:end], begin == 0, end == len(text)
        begin = end
    if not text:
        yield "", True, True


def _row_fragments(row: _MarkdownRow) -> Iterator[dict[str, object]]:
    for column, cell in enumerate(row["cells"]):
        for text, first, last in _cell_fragments(cell):
            yield {
                "redaction": [],
                "markdown_rows": None,
                "rows_only": True,
                "cell_fragment": {
                    "text": text,
                    "column": column,
                    "first": first,
                    "last": last,
                    "present": row["present"],
                },
            }


def _markdown_pages(rows: list[dict[str, object]]) -> Iterator[dict[str, object]]:
    page: list[_MarkdownRow] = []
    size = 0
    for original in rows:
        row = _markdown_row(original)
        # ASCII JSON is at least as large as its canonical wire form and
        # measuring the fields doesn't require sending any extra data.
        contribution = len(json.dumps(row, ensure_ascii=True)) + 1
        if page and size + contribution > _MARKDOWN_PAGE_BYTES:
            yield {"redaction": [], "markdown_rows": page, "rows_only": True}
            page, size = [], 0
        if contribution > _MARKDOWN_PAGE_BYTES:
            # One stored row can fit the store's frame but not a report
            # response after HTML escaping. Never truncate a large cell.
            yield from _row_fragments(row)
        else:
            page.append(row)
            size += contribution
    if page:
        yield {"redaction": [], "markdown_rows": page, "rows_only": True}


def _render_markdown_pages(
    rows: list[dict[str, object]], generated_at: str, guard_home: Path, runtime: NativeRuntimeStatus
) -> Iterator[str]:
    for page in _markdown_pages(rows):
        answer = _report(
            (),
            generated_at,
            guard_home,
            10.0,
            presentation=page,
            runtime=runtime,
        )
        if answer.presentation is None:
            raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
        yield answer.presentation["markdown"]["body"]


def _redaction_row(snapshot: GuardAgentInventorySnapshot) -> dict[str, object]:
    report = snapshot.redaction_report
    fields = report.get("redactedFields")
    return {
        "raw_values_included": report.get("rawSecretsIncluded") is True,
        "field_names": [str(field) for field in fields] if isinstance(fields, (list, tuple)) else [],
    }


def _markdown_row(row: dict[str, object]) -> _MarkdownRow:
    # Only display cells cross the wire. Never forward config paths, launch
    # commands, arbitrary metadata, snapshots or persisted artifact rows.
    names = ("artifact_name", "harness", "artifact_type", "source_scope", "trust_verdict")
    return {"cells": [str(row.get(name, "")) for name in names], "present": bool(row.get("present"))}


@dataclass(frozen=True, slots=True)
class _ReportReply:
    layer: dict[str, object]
    trust: dict[str, object]
    drift: dict[str, object]
    presentation: dict[str, Any] | None
    runtime: NativeRuntimeStatus


def _report(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    generated_at: str,
    guard_home: Path | None,
    timeout_seconds: float,
    *,
    presentation: dict[str, object] | None = None,
    runtime: NativeRuntimeStatus | None = None,
) -> _ReportReply:
    wire: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": native_execution._request_id("aibom_report_summaries"),
        "generated_at": generated_at,
        "snapshots": [_snapshot_row(snapshot) for snapshot in snapshots],
    }
    try:
        home = _resolve_digest_home(guard_home)
        if not ensure_resident_prerequisite(home):
            raise NativeAibomSummariesError("native_aibom_report_summaries_unavailable")
        # Resolve once, then select a wire shape for the same runtime.
        status = native_runtime_status() if runtime is None else runtime
        native_presentation = (
            presentation is not None
            and status.capabilities is not None
            and _PRESENTATION_FEATURE in status.capabilities.features
        )
        if native_presentation:
            wire["presentation"] = presentation
        request_sha256 = "sha256:" + _canonical_request_sha256(wire)
        decoded = native_execution._resident_request(
            operation="aibom_report_summaries",
            request=wire,
            guard_home=home,
            timeout_seconds=timeout_seconds,
            required_feature=_PRESENTATION_FEATURE if native_presentation else _FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=_MAX_WIRE_BYTES,
            # Success is recorded below, once the reply is known to be usable.
            record_success=False,
            status=status,
        )
    except (OSError, TypeError, ValueError) as error:
        raise NativeAibomSummariesError("native_aibom_report_summaries_unavailable") from error
    if decoded is None:
        raise NativeAibomSummariesError("native_aibom_report_summaries_unavailable")
    try:
        summaries = _validated_summaries(
            decoded,
            wire,
            request_sha256,
            presentation=native_presentation,
            markdown=presentation is not None
            and (presentation["markdown_rows"] is not None or "cell_fragment" in presentation),
            rows_only=presentation is not None and presentation.get("rows_only") is True,
            runtime=status,
        )
    except NativeAibomSummariesError:
        _record(home, status.identity, success=False)
        raise
    _record(home, status.identity, success=True)
    return summaries


def _snapshot_row(snapshot: GuardAgentInventorySnapshot) -> dict[str, object]:
    """Project one snapshot to the fields the summaries read.

    The findings and the sources reach the grammar only through how many there
    are, so the row carries the counts rather than the records.
    """

    return {
        "items": [_item_row(item) for item in snapshot.items],
        "finding_count": len(snapshot.findings),
        "source_count": len(snapshot.sources),
        "drift_states": [str(drift.state) for drift in snapshot.drift],
    }


def _item_row(item: Any) -> dict[str, object]:
    metadata = item.metadata if isinstance(item.metadata, dict) else {}
    return {
        "item_kind": str(item.item_kind),
        "risk_level": str(item.risk_level),
        "drift_state": str(item.drift_state),
        # Always present: a key the request omits digests differently on each
        # side of the call, and the reply would never bind to this request.
        "trust_resolution": _trust_shape(metadata.get("trustResolution")),
        "source_links": _links_shape(metadata.get("sourceLinks")),
        "source_of_truth": {} if isinstance(metadata.get("sourceOfTruth"), dict) else None,
    }


# Stored metadata is arbitrary and can be large. The grammar reads a source of
# truth for being an object, the source links for how many there are, and the
# trust resolution for being an object and for its score. The rows below keep
# exactly that shape, so the answer is the same and nested scan detail never
# counts against the request budget. Whether a value counts stays the
# resident's call.


def _trust_shape(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    score = value.get("trustScore")
    # A number is small however it is spelled; anything else reads as no score.
    return {"trustScore": score} if isinstance(score, int | float) else {}


def _links_shape(value: object) -> list[None] | None:
    return [None] * len(value) if isinstance(value, list) else None


def _validated_summaries(
    decoded: dict[str, Any],
    wire: dict[str, object],
    request_sha256: str,
    *,
    presentation: bool,
    markdown: bool,
    rows_only: bool,
    runtime: NativeRuntimeStatus,
) -> _ReportReply:
    if set(decoded) != _RESULT_KEYS or decoded.get("status") != "ok" or decoded.get("code") != "ok":
        raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
    if decoded.get("request_id") != wire["request_id"] or decoded.get("request_sha256") != request_sha256:
        raise NativeAibomSummariesError("native_aibom_report_summaries_request_mismatch")
    payload: Any = decoded.get("payload")
    expected_keys = {*_PAYLOAD_KEYS, "presentation"} if presentation else set(_PAYLOAD_KEYS)
    if not isinstance(payload, dict) or set(payload) != expected_keys:
        raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
    summaries = tuple(payload[key] for key in _PAYLOAD_KEYS)
    if not all(isinstance(summary, dict) for summary in summaries):
        raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
    layer, trust, drift = summaries
    if not presentation:
        return _ReportReply(layer, trust, drift, None, runtime)
    projected = payload["presentation"]
    if not isinstance(projected, dict) or set(projected) != {"redaction_report", "markdown"}:
        raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
    report = projected["redaction_report"]
    text = projected["markdown"]
    if (
        not isinstance(report, dict)
        or set(report) != {"rawValuesIncluded", "redactedFields", "symlinkItems", "snapshots"}
        or type(report["rawValuesIncluded"]) is not bool
        or not isinstance(report["redactedFields"], list)
        or not all(isinstance(field, str) for field in report["redactedFields"])
        or any(type(report[key]) is not int or report[key] < 0 for key in ("symlinkItems", "snapshots"))
        or (
            not (
                isinstance(text, dict)
                and set(text) == {"header", "body", "footer"}
                and all(isinstance(part, str) for part in text.values())
                and (not rows_only or not (text["header"] or text["footer"]))
            )
            if markdown
            else text is not None
        )
    ):
        raise NativeAibomSummariesError("native_aibom_report_summaries_invalid_result")
    # Preserve the existing export key order, independently of the wire map.
    projected["redaction_report"] = {
        key: report[key] for key in ("rawValuesIncluded", "redactedFields", "symlinkItems", "snapshots")
    }
    return _ReportReply(layer, trust, drift, projected, runtime)


def _record(home: Path, identity: NativeRuntimeIdentity | None, *, success: bool) -> None:
    if identity is None:
        return
    if success:
        native_record_resident_success(identity.sha256, home)
    else:
        native_record_resident_failure(identity.sha256, home, reason="native_aibom_report_summaries_result")

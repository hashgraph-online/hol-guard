"""Contributor triage metadata, never an admission or suppression mechanism."""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Sequence
from heapq import merge
from importlib.resources import files
from itertools import groupby
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .models import SEVERITY_ORDER, Finding, ScanResult
from .version import __version__

_COPY = cast(
    dict[str, list[str]],
    json.loads(
        files("codex_plugin_scanner.guard.contracts")
        .joinpath("contributor-review-copy.v1.json")
        .read_text(encoding="utf-8")
    ),
)
REVIEW_STEPS = tuple(_COPY["steps"])
_SCHEMA = "guard.scanner-contributor-review.v1"
_FEATURE = "native-scanner-contributor-review-v1"
_COMMAND = "scanner-contributor-review"
# One deadline and bounded stateless frames keep report coverage complete
# without silently switching authority on a runtime that offers this feature.
_MAX_FRAME_ROWS = 4096
_MAX_FRAMES = 64
_MAX_REPLY_BYTES = 96 * 1024
_Rank = tuple[int, ...]
_RankedRow = tuple[_Rank, int, int]
_ERROR = "native_scanner_contributor_review_unavailable"


class NativeContributorReviewUnavailableError(ValueError):
    """The selected runtime did not produce a complete contributor review."""


def contributor_review_lines(findings: tuple[Finding, ...]) -> tuple[str, ...]:
    """Render trusted guidance without interpolating untrusted finding text."""
    if not findings:
        return ()
    return (
        *_COPY["markdownPrefix"],
        *(f"{index}. {step}" for index, step in enumerate(REVIEW_STEPS, start=1)),
    )


def _finding_key(finding: Finding) -> tuple[str | int, ...]:
    return (
        -SEVERITY_ORDER[finding.severity],
        finding.rule_id,
        finding.file_path is not None,
        finding.file_path or "",
        finding.line_number is not None,
        finding.line_number or 0,
        finding.source,
        finding.category,
        finding.title,
        finding.description,
        finding.remediation is not None,
        finding.remediation or "",
    )


def _legacy_groups(findings: tuple[Finding, ...]) -> list[tuple[Finding, int]]:
    counts = Counter(findings)
    return [(finding, counts[finding]) for finding in sorted(counts, key=_finding_key)]


def _numeric_rows(findings: tuple[Finding, ...], deadline: float) -> list[_Rank]:
    # Intern each column independently, including the separate nullness flags.
    # Neither an original value nor a hash of one leaves Python. Rust receives
    # only ordinal relationships and performs the lexicographic evidence sort.
    columns = cast(Sequence[tuple[str | int, ...]], list(zip(*map(_finding_key, findings), strict=True)))
    ranks: list[list[int]] = []
    for values in columns:
        if time.monotonic() >= deadline:
            raise NativeContributorReviewUnavailableError(_ERROR)
        order = {value: rank for rank, value in enumerate(sorted(set(values)))}
        ranks.append([order[value] for value in values])
    return list(zip(*ranks, strict=True))


def _frame_groups(reply: dict[str, object], rows: Sequence[_Rank], offset: int) -> list[_RankedRow]:
    groups = reply.get("groups")
    if set(reply) != {"schema", "groups"} or reply["schema"] != _SCHEMA or not isinstance(groups, list):
        raise NativeContributorReviewUnavailableError(_ERROR)
    typed_groups = cast(list[object], groups)
    if len(typed_groups) > len(rows):
        raise NativeContributorReviewUnavailableError(_ERROR)

    projection: list[_RankedRow] = []
    visited: set[int] = set()
    previous: _Rank | None = None
    for raw in typed_groups:
        if not isinstance(raw, list):
            raise NativeContributorReviewUnavailableError(_ERROR)
        ordinals = cast(list[object], raw)
        if not ordinals or len(ordinals) > len(rows):
            raise NativeContributorReviewUnavailableError(_ERROR)
        first = ordinals[0]
        if type(first) is not int or not 0 <= first < len(rows):
            raise NativeContributorReviewUnavailableError(_ERROR)
        rank = rows[first]
        if previous is not None and rank <= previous:
            raise NativeContributorReviewUnavailableError(_ERROR)
        last = -1
        for ordinal in ordinals:
            if (
                type(ordinal) is not int
                or not last < ordinal < len(rows)
                or ordinal in visited
                or rows[ordinal] != rank
            ):
                raise NativeContributorReviewUnavailableError(_ERROR)
            visited.add(ordinal)
            last = ordinal
        previous = rank
        projection.append((rank, offset + first, len(ordinals)))
    if len(visited) != len(rows):
        raise NativeContributorReviewUnavailableError(_ERROR)
    return projection


def _groups(findings: tuple[Finding, ...]) -> list[tuple[Finding, int]]:
    deadline = time.monotonic() + 10.0
    selected = False
    rows: list[_Rank] = []
    offset = 0

    def request() -> dict[str, object]:
        nonlocal selected, rows
        if not selected:
            selected = True
            if len(findings) > _MAX_FRAME_ROWS * _MAX_FRAMES:
                raise NativeContributorReviewUnavailableError(_ERROR)
            rows = _numeric_rows(findings, deadline)
        if time.monotonic() >= deadline:
            raise NativeContributorReviewUnavailableError(_ERROR)
        return {"schema": _SCHEMA, "rows": rows[offset : offset + _MAX_FRAME_ROWS]}

    partitions: list[list[_RankedRow]] = []
    try:
        while True:
            reply = runtime_answer(_FEATURE, _COMMAND, request, output_limit=_MAX_REPLY_BYTES, deadline=deadline)
            if reply is None:
                if not selected:
                    # Older peers and standalone PyPI wheels keep exact report semantics.
                    return _legacy_groups(findings)
                raise NativeContributorReviewUnavailableError(_ERROR)
            partitions.append(_frame_groups(reply, rows[offset : offset + _MAX_FRAME_ROWS], offset))
            offset += _MAX_FRAME_ROWS
            if offset >= len(rows):
                break
    except (OSError, RuntimeError, ValueError, TypeError):
        raise NativeContributorReviewUnavailableError(_ERROR) from None

    if len(partitions) == 1:
        return [(findings[ordinal], count) for _, ordinal, count in partitions[0]]
    # Native frames are individually sorted/reduced. Only reconcile their
    # ordered numeric partitions; never reorder or group raw evidence here.
    result: list[tuple[Finding, int]] = []
    for _, partials in groupby(merge(*partitions), key=lambda row: row[0]):
        total = 0
        representative = 0
        for _, ordinal, count in partials:
            representative = ordinal
            total += count
        result.append((findings[representative], total))
    return result


def build_contributor_review(result: ScanResult) -> dict[str, object]:
    """Group visible report evidence without adjudicating or suppressing any finding."""

    groups = _groups(result.findings)
    return {
        "schemaVersion": "contributor-review.v1",
        "purpose": "report-only",
        "automaticApproval": False,
        "sourceBoundAttestation": False,
        "scannerVersion": __version__,
        "findingCount": len(result.findings),
        "distinctEvidenceCount": len(groups),
        "groups": [
            {
                "reportGroup": index,
                "ruleId": finding.rule_id,
                "severity": finding.severity.value,
                "filePath": finding.file_path,
                "lineNumber": finding.line_number,
                "source": finding.source,
                "category": finding.category,
                "title": finding.title,
                "description": finding.description,
                "remediation": finding.remediation,
                "occurrences": occurrences,
                "disposition": "not-adjudicated",
            }
            for index, (finding, occurrences) in enumerate(groups, start=1)
        ],
        "steps": list(REVIEW_STEPS) if result.findings else [],
    }

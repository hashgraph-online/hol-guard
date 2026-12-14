"""Contributor triage metadata, never an admission or suppression mechanism."""

from __future__ import annotations

import base64
import json
import os
import time
from collections import Counter
from collections.abc import Iterator, Sequence
from importlib.resources import files
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .guard.native_process_stop_scope import native_process_stop_requested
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
_SCHEMA = "guard.scanner-contributor-review.v2"
_FEATURE = "native-scanner-contributor-review-v2"
_COMMAND = "scanner-contributor-review"
# Smaller Windows frames avoid making report latency depend on pipe timer granularity.
# Larger reports still use bounded partitions and retain every finding.
_MAX_ROWS = 32_768 if os.name == "nt" else 262_144
_RANK_BYTES = 3
_COLUMNS = 12
_ROW_BYTES = _RANK_BYTES * _COLUMNS
_MAX_REPLY_BYTES = _MAX_ROWS * 9 + 128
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


def _check_budget(deadline: float) -> None:
    if time.monotonic() >= deadline or native_process_stop_requested():
        raise NativeContributorReviewUnavailableError(_ERROR)


def _pack_ranks(findings: tuple[Finding, ...], deadline: float, *, width: int = _RANK_BYTES) -> bytearray:
    # Encode only relative order/equality, never original values or their hashes.
    columns: list[list[str | int]] = [[] for _ in range(_COLUMNS)]
    for index, finding in enumerate(findings):
        if index % 4096 == 0:
            _check_budget(deadline)
        for column, value in zip(columns, _finding_key(finding), strict=True):
            column.append(value)
    stride = width * _COLUMNS
    packed = bytearray(len(findings) * stride)
    for column, values in enumerate(columns):
        _check_budget(deadline)
        order = {value: rank for rank, value in enumerate(sorted(set(values)))}
        offset = column * width
        for index, value in enumerate(values):
            if index % 4096 == 0:
                _check_budget(deadline)
            start = index * stride + offset
            packed[start : start + width] = order[value].to_bytes(width, "big")
    return packed


def _validated_groups(
    reply: dict[str, object],
    packed: bytearray,
    findings: tuple[Finding, ...],
    deadline: float,
) -> list[tuple[Finding, int]]:
    groups = reply.get("groups")
    if set(reply) != {"schema", "groups"} or reply["schema"] != _SCHEMA or not isinstance(groups, list):
        raise NativeContributorReviewUnavailableError(_ERROR)
    members = cast(list[object], groups)
    count = len(findings)
    if len(members) > count:
        raise NativeContributorReviewUnavailableError(_ERROR)
    result: list[tuple[Finding, int]] = []
    visited = bytearray(count)
    total = 0
    previous: bytearray | None = None
    for raw in members:
        if not isinstance(raw, list):
            raise NativeContributorReviewUnavailableError(_ERROR)
        ordinals = cast(list[object], raw)
        if not ordinals or len(ordinals) > count - total:
            raise NativeContributorReviewUnavailableError(_ERROR)
        first = ordinals[0]
        if type(first) is not int or not 0 <= first < count:
            raise NativeContributorReviewUnavailableError(_ERROR)
        rank = packed[first * _ROW_BYTES : (first + 1) * _ROW_BYTES]
        if previous is not None and rank <= previous:
            raise NativeContributorReviewUnavailableError(_ERROR)
        last = -1
        for ordinal in ordinals:
            if total % 4096 == 0:
                _check_budget(deadline)
            if (
                type(ordinal) is not int
                or not last < ordinal < count
                or visited[ordinal]
                or packed[ordinal * _ROW_BYTES : (ordinal + 1) * _ROW_BYTES] != rank
            ):
                raise NativeContributorReviewUnavailableError(_ERROR)
            visited[ordinal] = 1
            total += 1
            last = ordinal
        previous = rank
        result.append((findings[first], len(ordinals)))
    _check_budget(deadline)
    if total != count:
        raise NativeContributorReviewUnavailableError(_ERROR)
    return result


def _wire(packed: bytearray, count: int) -> dict[str, object]:
    return {
        "schema": _SCHEMA,
        "row_count": count,
        "ranks": base64.b64encode(packed).decode("ascii"),
    }


def _prefix_ranges(packed: bytearray, stride: int, count: int) -> Iterator[tuple[Sequence[int], bool]]:
    """Split in numeric byte-prefix order; never split an equal-key range."""
    pending: list[tuple[Sequence[int], int]] = [(range(count), 0)]
    while pending:
        _check_budget(float("inf"))
        indexes, offset = pending.pop()
        if len(indexes) <= _MAX_ROWS:
            yield indexes, False
        elif offset == stride:
            # Only a complete equal key can remain larger than one frame.
            yield indexes, True
        else:
            first = indexes[0] * stride
            # Find the next differing byte with a fast contiguous comparison;
            # no per-column walks for a large run of completely equal keys.
            common = stride
            for index, ordinal in enumerate(indexes):
                if index % 4096 == 0:
                    _check_budget(float("inf"))
                start = ordinal * stride
                if packed[start + offset : start + common] != packed[first + offset : first + common]:
                    for position in range(offset, common):
                        if packed[start + position] != packed[first + position]:
                            common = position
                            break
                    if common == offset:
                        break
            offset = common
            if offset == stride:
                yield indexes, True
                continue
            buckets: list[list[int]] = [[] for _ in range(256)]
            for index, ordinal in enumerate(indexes):
                if index % 4096 == 0:
                    _check_budget(float("inf"))
                buckets[packed[ordinal * stride + offset]].append(ordinal)
            pending.extend((bucket, offset + 1) for bucket in reversed(buckets) if bucket)


def _large_frame(findings: tuple[Finding, ...]) -> list[tuple[Finding, int]]:
    deadline = time.monotonic() + 10.0
    packed = bytearray()

    def request() -> dict[str, object]:
        nonlocal packed
        packed = _pack_ranks(findings, deadline)
        return _wire(packed, len(findings))

    reply = runtime_answer(
        _FEATURE, _COMMAND, request, output_limit=_MAX_REPLY_BYTES, deadline=deadline, bounded_input=True
    )
    if reply is None:
        raise NativeContributorReviewUnavailableError(_ERROR)
    return _validated_groups(reply, packed, findings, deadline)


def _oversized_equal_range(findings: tuple[Finding, ...], indexes: Sequence[int]) -> tuple[Finding, int]:
    # Only complete equal-key leaves take this path. Each rank column is
    # necessarily all zero after local interning; original values stay local.
    carry: dict[str, int] | None = None
    for start in range(0, len(indexes), _MAX_ROWS):
        deadline = time.monotonic() + 10.0
        end = min(start + _MAX_ROWS, len(indexes))

        def request(
            count: int = end - start,
            first: int = indexes[start],
            prior: dict[str, int] | None = carry,
            frame_deadline: float = deadline,
        ) -> dict[str, object]:
            _check_budget(frame_deadline)
            return {
                **_wire(bytearray(count * _ROW_BYTES), count),
                "uniform": {"first_ordinal": first, "prior": prior},
            }

        reply = runtime_answer(_FEATURE, _COMMAND, request, output_limit=512, deadline=deadline, bounded_input=True)
        _check_budget(deadline)
        if reply is None or set(reply) != {"schema", "carry"} or reply["schema"] != _SCHEMA:
            raise NativeContributorReviewUnavailableError(_ERROR)
        new_carry = reply["carry"]
        if not isinstance(new_carry, dict):
            raise NativeContributorReviewUnavailableError(_ERROR)
        state = cast(dict[object, object], new_carry)
        ordinal, consumed = state.get("first_ordinal"), state.get("count")
        if set(state) != {"count", "first_ordinal"} or (
            type(ordinal) is not int or ordinal != indexes[0] or type(consumed) is not int or consumed != end
        ):
            raise NativeContributorReviewUnavailableError(_ERROR)
        carry = {"first_ordinal": ordinal, "count": consumed}
    if carry is None:
        raise NativeContributorReviewUnavailableError(_ERROR)
    return findings[carry["first_ordinal"]], carry["count"]


def _large_groups(findings: tuple[Finding, ...]) -> list[tuple[Finding, int]]:
    # Python indexes fit in at most eight bytes on supported hosts. Partition
    # numerically, then locally re-intern each complete frame for the dense wire.
    width = max(1, ((len(findings) - 1).bit_length() + 7) // 8)
    packed = _pack_ranks(findings, float("inf"), width=width)
    output: list[tuple[Finding, int]] = []
    frame: list[int] = []
    for indexes, uniform in _prefix_ranges(packed, width * _COLUMNS, len(findings)):
        if frame and (uniform or len(frame) + len(indexes) > _MAX_ROWS):
            output.extend(_large_frame(tuple(findings[index] for index in frame)))
            frame.clear()
        if uniform:
            output.append(_oversized_equal_range(findings, indexes))
        else:
            frame.extend(indexes)
    if frame:
        output.extend(_large_frame(tuple(findings[index] for index in frame)))
    _check_budget(float("inf"))
    return output


def _groups(findings: tuple[Finding, ...]) -> list[tuple[Finding, int]]:
    deadline = time.monotonic() + 10.0
    selected = False
    packed = bytearray()

    def request() -> dict[str, object] | None:
        nonlocal selected, packed
        selected = True
        _check_budget(deadline)
        if len(findings) > _MAX_ROWS:
            return None
        packed = _pack_ranks(findings, deadline)
        return _wire(packed, len(findings))

    try:
        reply = runtime_answer(
            _FEATURE,
            _COMMAND,
            request,
            output_limit=_MAX_REPLY_BYTES,
            deadline=deadline,
            bounded_input=True,
        )
        if selected and len(findings) > _MAX_ROWS:
            if reply is not None:
                raise NativeContributorReviewUnavailableError(_ERROR)
            return _large_groups(findings)
        if reply is None:
            if not selected:
                # Older peers and standalone PyPI wheels keep exact report semantics.
                if native_process_stop_requested():
                    raise NativeContributorReviewUnavailableError(_ERROR)
                return _legacy_groups(findings)
            raise NativeContributorReviewUnavailableError(_ERROR)
        if not selected:
            raise NativeContributorReviewUnavailableError(_ERROR)
        return _validated_groups(reply, packed, findings, deadline)
    except (OSError, RuntimeError, ValueError, TypeError):
        raise NativeContributorReviewUnavailableError(_ERROR) from None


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

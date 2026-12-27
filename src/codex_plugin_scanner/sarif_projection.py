"""Bounded numeric bridge for offline SARIF projection."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .guard.native_process_stop_scope import native_process_stop_requested
from .models import SEVERITY_ORDER, Finding

_FEATURE = "native-scanner-sarif-projection-v1"
_COMMAND = "scanner-sarif-projection"
_SCHEMA = "guard.scanner-sarif-projection.v1"
_ERROR = "Native SARIF projection unavailable; no SARIF report was written."
_MAX_ROWS = 2048
_MAX_REPLY = 512 * 1024
_LIFETIME = 10.0
_Row = tuple[int, int, int, bool, bool, bool]
_Winner = tuple[int, int, int]
ProjectRow = tuple[int, int, int, int]  # ordinal, level, evidence confidence, location


class NativeSarifProjectionError(RuntimeError):
    """A selected runtime could not produce a complete SARIF projection."""


def _items(value: object, length: int) -> list[object]:
    if not isinstance(value, list) or len(value) != length:
        raise NativeSarifProjectionError(_ERROR)
    return cast(list[object], value)


def _numbers(value: object, length: int) -> list[int]:
    result = _items(value, length)
    if any(type(part) is not int for part in result):
        raise NativeSarifProjectionError(_ERROR)
    return cast(list[int], result)


def _validate(
    reply: dict[str, object], rows: Sequence[_Row], prior: dict[int, tuple[int, int]]
) -> tuple[list[list[ProjectRow]], dict[int, tuple[int, int]]]:
    if set(reply) != {"schema", "buckets", "winners"} or reply["schema"] != _SCHEMA:
        raise NativeSarifProjectionError(_ERROR)
    width = len(rows)
    start = rows[0][0]
    covered = bytearray(width)
    buckets: list[list[ProjectRow]] = []
    for index, raw_rows in enumerate(_items(reply["buckets"], 5)):
        if not isinstance(raw_rows, list) or len(raw_rows) > width:
            raise NativeSarifProjectionError(_ERROR)
        bucket: list[ProjectRow] = []
        last = start - 1
        for raw_row in cast(list[object], raw_rows):
            ordinal, level, confidence, location = _numbers(raw_row, 4)
            if not last < ordinal < start + width or covered[ordinal - start]:
                raise NativeSarifProjectionError(_ERROR)
            _, _, rank, cisco, path, line = rows[ordinal - start]
            if (
                rank != 5 - index
                or level != (2 if rank >= 4 else int(rank == 3))
                or confidence != int(cisco)
                or location not in ((1, 2) if path else (0,))
                or (location == 2) != (path and line)
            ):
                raise NativeSarifProjectionError(_ERROR)
            covered[ordinal - start] = 1
            last = ordinal
            bucket.append((ordinal, level, confidence, location))
        buckets.append(bucket)
    if not all(covered):
        raise NativeSarifProjectionError(_ERROR)
    touched = {row[1] for row in rows}
    winners: dict[int, tuple[int, int]] = {}
    for raw in _items(reply["winners"], len(touched)):
        token, rank, ordinal = _numbers(raw, 3)
        if token in winners or token not in touched:
            raise NativeSarifProjectionError(_ERROR)
        if not 0 <= ordinal < start + width:
            raise NativeSarifProjectionError(_ERROR)
        if ordinal < start:
            if prior.get(token) != (rank, ordinal):
                raise NativeSarifProjectionError(_ERROR)
        elif rows[ordinal - start][1:3] != (token, rank):
            raise NativeSarifProjectionError(_ERROR)
        winners[token] = (rank, ordinal)
    return buckets, winners


def project_sarif(
    findings: tuple[Finding, ...],
) -> tuple[list[ProjectRow], set[int]] | None:
    """Return ordered SARIF row references and rule members, or supported legacy."""
    if native_process_stop_requested():
        raise NativeSarifProjectionError(_ERROR)
    if not findings:
        return [], set()
    frames = (len(findings) + _MAX_ROWS - 1) // _MAX_ROWS
    deadline = time.monotonic() + _LIFETIME * frames
    selected = False
    tokens: dict[str, int] = {}
    winners: dict[int, tuple[int, int]] = {}
    groups: list[list[ProjectRow]] = [[] for _ in range(5)]
    try:
        for start in range(0, len(findings), _MAX_ROWS):
            rows: list[_Row] = []
            frame_deadline = min(deadline, time.monotonic() + _LIFETIME)

            def request(
                start: int = start,
                rows: list[_Row] = rows,
                frame_deadline: float = frame_deadline,
            ) -> dict[str, object]:
                nonlocal selected
                selected = True
                if time.monotonic() >= frame_deadline:
                    raise NativeSarifProjectionError(_ERROR)
                for ordinal, finding in enumerate(findings[start : start + _MAX_ROWS], start=start):
                    token = tokens.setdefault(finding.rule_id, len(tokens))
                    rows.append(
                        (
                            ordinal,
                            token,
                            SEVERITY_ORDER[finding.severity],
                            finding.source.startswith("cisco-"),
                            bool(finding.file_path),
                            bool(finding.line_number),
                        )
                    )
                priors: list[_Winner] = [
                    (token, *winners[token]) for token in {row[1] for row in rows} if token in winners
                ]
                return {"schema": _SCHEMA, "rows": rows, "prior_winners": priors}

            answer = runtime_answer(
                _FEATURE,
                _COMMAND,
                request,
                output_limit=_MAX_REPLY,
                deadline=frame_deadline,
            )
            if answer is None and not selected:
                if native_process_stop_requested():
                    raise NativeSarifProjectionError(_ERROR)
                return None
            if answer is None or not rows or time.monotonic() >= frame_deadline:
                raise NativeSarifProjectionError(_ERROR)
            frame, identified = _validate(answer, rows, winners)
            for destination, bucket in zip(groups, frame, strict=True):
                destination.extend(bucket)
            winners.update(identified)
        if time.monotonic() >= deadline:
            raise NativeSarifProjectionError(_ERROR)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NativeSarifProjectionError(_ERROR) from None
    return [item for bucket in groups for item in bucket], {item[1] for item in winners.values()}

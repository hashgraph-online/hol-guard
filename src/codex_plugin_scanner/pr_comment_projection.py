"""Bounded numeric transport for offline pull request comment presentation."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .guard.native_process_stop_scope import native_process_stop_requested
from .models import SEVERITY_ORDER, Finding

_FEATURE = "native-scanner-pr-comment-projection-v1"
_COMMAND = "scanner-pr-comment-projection"
_SCHEMA = "guard.scanner-pr-comment-projection.v1"
_MAX_ROWS = 2048
_MAX_REPLY = 512 * 1024
_TIMEOUT = 10.0
_ERROR = "Native pull request comment projection unavailable."
_Row = tuple[int, int, int, int, int, bool, bool, bool]
_Key = tuple[int, int, int, int, int]


class NativePrCommentProjectionError(RuntimeError):
    """The selected native runtime could not produce the complete comment facts."""


@dataclass(frozen=True, slots=True)
class ScanProjection:
    passed: bool
    severity: int
    first_remediation: int | None
    rows: tuple[tuple[int, int], ...]
    empty: bool
    omitted: bool
    age: str


@dataclass(frozen=True, slots=True)
class VerifyProjection:
    passed: bool
    total: int
    rows: tuple[tuple[int, bool], ...]


def _bool(value: object) -> bool:
    if type(value) is not bool:
        raise NativePrCommentProjectionError(_ERROR)
    return value


def _int(value: object, cap: int) -> int:
    if type(value) is not int or not 0 <= value <= cap:
        raise NativePrCommentProjectionError(_ERROR)
    return value


def _list(value: object, cap: int) -> list[object]:
    if not isinstance(value, list) or len(value) > cap:
        raise NativePrCommentProjectionError(_ERROR)
    return cast(list[object], value)


def _ranked(rows: tuple[Finding, ...]) -> tuple[dict[str, int], dict[str, int], dict[int, int]]:
    return (
        {rule: index for index, rule in enumerate(sorted({f.rule_id for f in rows}))},
        {path: index for index, path in enumerate(sorted({f.file_path or "" for f in rows}))},
        {line: index for index, line in enumerate(sorted({f.line_number or 0 for f in rows}))},
    )


def _key(row: _Row) -> _Key:
    ordinal, rank, rule, path, line, *_ = row
    return 5 - rank, rule, path, line, ordinal


def _frame(start: int, total: int, limit: int, detailed: bool, passed: bool) -> dict[str, object]:
    return {
        "start": start,
        "total": total,
        "limit": min(abs(limit), total),
        "negative_limit": limit < 0,
        "detailed": detailed,
        "pass": passed,
    }


def _end(total: int, limit: int, detailed: bool) -> int:
    return slice(None, limit).indices(total)[1] if detailed else 0


def _check() -> None:
    if native_process_stop_requested():
        raise NativePrCommentProjectionError(_ERROR)


def _key_reply(value: object, total: int) -> _Key | None:
    if value is None:
        return None
    fields = _list(value, 5)
    if len(fields) != 5 or not total:
        raise NativePrCommentProjectionError(_ERROR)
    return (
        _int(fields[0], 4),
        _int(fields[1], total - 1),
        _int(fields[2], total - 1),
        _int(fields[3], total - 1),
        _int(fields[4], total - 1),
    )


_RankMaps = tuple[dict[str, int], dict[str, int], dict[int, int]]


@dataclass(slots=True)
class _Ranking:
    maps: _RankMaps | None = None
    selected: bool = False


@dataclass(slots=True)
class _ScanRequest:
    findings: tuple[Finding, ...]
    start: int
    frame: dict[str, object]
    prior: dict[str, object]
    age: int | None
    sent: list[_Row]
    ranking: _Ranking

    def __call__(self) -> dict[str, object]:
        self.ranking.selected = True
        _check()
        if self.ranking.maps is None:
            self.ranking.maps = _ranked(self.findings)
        rule_map, path_map, line_map = self.ranking.maps
        stop = self.start + _MAX_ROWS
        for ordinal, finding in enumerate(self.findings[self.start : stop], start=self.start):
            self.sent.append(
                (
                    ordinal,
                    SEVERITY_ORDER[finding.severity],
                    rule_map[finding.rule_id],
                    path_map[finding.file_path or ""],
                    line_map[finding.line_number or 0],
                    bool(finding.remediation),
                    finding.file_path is not None,
                    finding.line_number is not None,
                )
            )
        return {
            "op": "scan",
            "schema": _SCHEMA,
            "frame": self.frame,
            "rows": self.sent,
            "prior": self.prior,
            "age_seconds": self.age,
        }


def project_scan(
    findings: tuple[Finding, ...], *, limit: int, detailed: bool, passed: bool, age: int | None
) -> ScanProjection | None:
    """Project an entire scan comment, retaining raw evidence in the caller."""
    _check()
    total = len(findings)
    stop = _end(total, limit, detailed)
    rows: list[tuple[int, int]] = []
    severity = 0
    winner: _Key | None = None
    ranking = _Ranking()
    age_text = "unknown"
    empty = omitted = False
    try:
        for start in range(0, max(1, total), _MAX_ROWS):
            sent: list[_Row] = []
            frame = _frame(start, total, limit, detailed, passed)
            prior: dict[str, object] = {"severity": severity, "remediation": winner}

            request = _ScanRequest(findings, start, frame, prior, age, sent, ranking)
            deadline = time.monotonic() + _TIMEOUT
            reply = runtime_answer(_FEATURE, _COMMAND, request, output_limit=_MAX_REPLY, deadline=deadline)
            if reply is None and not ranking.selected:
                _check()
                return None
            if reply is None or time.monotonic() >= deadline:
                raise NativePrCommentProjectionError(_ERROR)
            if (
                set(reply) != {"schema", "pass", "state", "rows", "empty", "omitted", "age"}
                or reply["schema"] != _SCHEMA
                or _bool(reply["pass"]) != passed
                or _bool(reply["empty"]) != (detailed and not stop)
                or _bool(reply["omitted"]) != bool(stop and total > limit)
            ):
                raise NativePrCommentProjectionError(_ERROR)
            empty = _bool(reply["empty"])
            omitted = _bool(reply["omitted"])
            age_answer = _list(reply["age"], 2)
            if len(age_answer) != 2:
                raise NativePrCommentProjectionError(_ERROR)
            unit = _int(age_answer[0], 3)
            amount = _int(age_answer[1], 2**63 - 1)
            new_age_text = "unknown" if not unit else f"{amount}{('m', 'h', 'd')[unit - 1]}"
            if start and new_age_text != age_text:
                raise NativePrCommentProjectionError(_ERROR)
            age_text = new_age_text
            state = reply["state"]
            if not isinstance(state, dict) or set(state) != {"severity", "remediation"}:
                raise NativePrCommentProjectionError(_ERROR)
            state = cast(dict[str, object], state)
            severity = _int(state["severity"], 5)
            candidate = _key_reply(state["remediation"], total)
            if candidate != winner:
                if candidate is None or not start <= candidate[-1] < start + len(sent):
                    raise NativePrCommentProjectionError(_ERROR)
                original = sent[candidate[-1] - start]
                if not original[5] or candidate != _key(original):
                    raise NativePrCommentProjectionError(_ERROR)
            winner = candidate
            expected = max(0, min(start + len(sent), stop) - start)
            projected = _list(reply["rows"], expected)
            if len(projected) != expected:
                raise NativePrCommentProjectionError(_ERROR)
            for index, pair in enumerate(projected):
                values = _list(pair, 2)
                if len(values) != 2 or _int(values[0], total - 1) != start + index:
                    raise NativePrCommentProjectionError(_ERROR)
                layout = _int(values[1], 2)
                source = sent[index]
                if layout != (1 + int(source[7]) if source[6] else 0):
                    raise NativePrCommentProjectionError(_ERROR)
                rows.append((start + index, layout))
        _check()
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NativePrCommentProjectionError(_ERROR) from None
    return ScanProjection(
        passed, severity, None if winner is None else winner[-1], tuple(rows), empty, omitted, age_text
    )


def project_verify(cases: list[object], *, limit: int, detailed: bool, passed: bool) -> VerifyProjection | None:
    """Select presentation rows after applying the original, unfiltered slice."""
    _check()
    total = len(cases)
    stop = _end(total, limit, detailed)
    result: list[tuple[int, bool]] = []
    selected = False
    try:
        # Verification does not reduce unseen rows. The total is the original list length.
        for start in range(0, max(1, stop), _MAX_ROWS):
            last = min(start + _MAX_ROWS, stop)
            frame = _frame(start, total, limit, detailed, passed)
            sent: list[tuple[int, bool, bool]] = []

            def build(
                start: int = start,
                last: int = last,
                frame: dict[str, object] = frame,
                sent: list[tuple[int, bool, bool]] = sent,
            ) -> dict[str, object]:
                nonlocal selected
                selected = True
                _check()
                for ordinal, row in enumerate(cases[start:last], start=start):
                    is_case = isinstance(row, dict)
                    success = bool(cast(dict[object, object], row).get("passed")) if is_case else False
                    sent.append((ordinal, is_case, success))
                return {"op": "verify", "schema": _SCHEMA, "frame": frame, "rows": sent}

            deadline = time.monotonic() + _TIMEOUT
            reply = runtime_answer(_FEATURE, _COMMAND, build, output_limit=_MAX_REPLY, deadline=deadline)
            if reply is None and not selected:
                _check()
                return None
            if reply is None or time.monotonic() >= deadline:
                raise NativePrCommentProjectionError(_ERROR)
            if (
                set(reply) != {"schema", "pass", "total", "rows"}
                or reply["schema"] != _SCHEMA
                or _bool(reply["pass"]) != passed
                or _int(reply["total"], total) != total
            ):
                raise NativePrCommentProjectionError(_ERROR)
            expected = [(ordinal, passed) for ordinal, is_case, passed in sent if is_case]
            verified = _list(reply["rows"], len(expected))
            if len(verified) != len(expected):
                raise NativePrCommentProjectionError(_ERROR)
            for pair, identity in zip(verified, expected, strict=True):
                values = _list(pair, 2)
                if len(values) != 2:
                    raise NativePrCommentProjectionError(_ERROR)
                actual = (_int(values[0], total - 1), _bool(values[1]))
                if actual != identity:
                    raise NativePrCommentProjectionError(_ERROR)
                result.append(actual)
        _check()
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NativePrCommentProjectionError(_ERROR) from None
    return VerifyProjection(passed, total, tuple(result))

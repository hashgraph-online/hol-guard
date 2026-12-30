"""Analyzer coverage facts for consumer reports, with exact older-runtime compatibility."""

from __future__ import annotations

import time
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .guard.native_process_stop_scope import native_process_stop_requested
from .models import IntegrationResult, ScanResult


def _metadata(integration: IntegrationResult, key: str, default: str) -> object:
    # Third-party adapters can supply malformed values despite the model annotation.
    return integration.metadata.get(key, default)


def _input_coverage(integration: IntegrationResult) -> int:
    # Absent is the legacy default. Explicit unknown formats leave input unchecked.
    value = _metadata(integration, "input_coverage", "complete")
    return {"complete": 0, "skipped": 2}.get(value.strip().lower(), 1) if isinstance(value, str) else 1


def _failed_analyzers(integration: IntegrationResult) -> tuple[str, ...]:
    raw = _metadata(integration, "analyzer_gaps", "")
    if not isinstance(raw, str):
        return ("unknown",)
    if not raw:
        return ()
    # A producer reported failures but omitted every analyzer name.
    return tuple(dict.fromkeys(item.strip() for item in raw.split(",") if item.strip())) or ("unknown",)


def _inapplicable(integration: IntegrationResult) -> bool:
    status = integration.status.strip().lower()
    exempt = status == "not_applicable" or (
        status == "skipped" and integration.metadata.get("applicability") == "not_applicable"
    )
    return exempt and not _input_coverage(integration) and not _failed_analyzers(integration)


def _integration_analyzers(integration: IntegrationResult) -> tuple[str, ...]:
    raw = _metadata(integration, "analyzers", "")
    return tuple(name.strip() for name in raw.split(",") if name.strip()) if isinstance(raw, str) else ()


_ANALYZER_SCHEMA = "guard.scanner-analyzer-availability.v1"
_ANALYZER_FEATURE = "native-scanner-analyzer-availability-v1"
_ANALYZER_ERROR = "native_scanner_analyzer_availability_unavailable"
_ANALYZER_KINDS = (
    "",
    "analyzer_incomplete",
    "analyzer_unavailable",
    "analyzer_timeout",
    "analyzer_failed",
    "analyzer_skipped",
)


_Fact = tuple[int, int, bool, bool]
_Row = tuple[bool, bool, int, int]


def _expected_row(fact: _Fact) -> _Row:
    """The finite native response contract, also used by older runtimes."""
    status, coverage, inapplicable, failed = fact
    if inapplicable:
        return False, False, 0, 0
    complete = status == 1
    if failed:
        gap = 6
    elif complete:
        gap = 0
    else:
        gap = max(1, status) - int(status > 1)
    return True, not complete, coverage if complete else 0, gap


def _legacy_rows(facts: list[_Fact]) -> list[list[object]]:
    return [list(_expected_row(fact)) for fact in facts]


class NativeAnalyzerAvailabilityError(ValueError):
    """A selected runtime could not provide complete analyzer coverage."""


def analyzer_availability(result: ScanResult) -> tuple[int, list[dict[str, object]], list[tuple[str, list[str]]]]:
    selected = False
    legacy = False
    gaps: list[dict[str, object]] = []
    basis: list[tuple[str, list[str]]] = []
    incomplete = 0
    statuses = {
        "enabled": 1,
        "completed": 1,
        "passed": 1,
        "ok": 1,
        "unavailable": 3,
        "timed_out": 4,
        "timeout": 4,
        "failed": 5,
        "error": 5,
        "skipped": 6,
    }

    def add_gap(
        kind: str, name: str, status: str, analyzer: str | None = None, analyzers: tuple[str, ...] = ()
    ) -> None:
        item: dict[str, object] = {
            "id": f"{kind}:{name}" + (f":{analyzer}" if analyzer is not None else ""),
            "kind": kind,
            "name": name,
            "status": status,
        }
        if analyzer is not None:
            item["analyzer"] = analyzer
        elif analyzers:
            item["analyzers"] = list(analyzers)
        gaps.append(item)

    try:
        for start in range(0, len(result.integrations), 4096):
            deadline = time.monotonic() + 10.0
            batch = result.integrations[start : start + 4096]
            names = tuple(it.status.strip().lower() for it in batch)
            failed = tuple(_failed_analyzers(it) for it in batch)

            facts: list[_Fact] = []

            def collect(
                members: tuple[IntegrationResult, ...] = batch,
                states: tuple[str, ...] = names,
                reported_failures: tuple[tuple[str, ...], ...] = failed,
            ) -> list[_Fact]:
                return [
                    (statuses.get(status, 0), _input_coverage(it), _inapplicable(it), bool(failures))
                    for it, status, failures in zip(members, states, reported_failures, strict=True)
                ]

            def request(members: list[_Fact] = facts) -> dict[str, object]:
                nonlocal selected
                selected = True
                members.extend(collect())
                return {"schema": _ANALYZER_SCHEMA, "rows": members}

            rows: object = None
            if not legacy:
                answer = runtime_answer(
                    _ANALYZER_FEATURE,
                    "scanner-analyzer-availability",
                    request,
                    deadline=deadline,
                    output_limit=128 * 1024,
                )
                if answer is None and not selected and not native_process_stop_requested():
                    legacy = True
                elif answer is None or set(answer) != {"schema", "rows"} or answer["schema"] != _ANALYZER_SCHEMA:
                    raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
                else:
                    rows = answer["rows"]
            if legacy:
                facts = collect()
                rows = _legacy_rows(facts)
            if (
                not isinstance(rows, list)
                or len(cast(list[object], rows)) != len(batch)
                or (not legacy and time.monotonic() >= deadline)
            ):
                raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
            for it, status, failures, fact, row in zip(
                batch, names, failed, facts, cast(list[object], rows), strict=True
            ):
                if not isinstance(row, list) or len(cast(list[object], row)) != 4:
                    raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
                include, missing, partial, gap = cast(list[object], row)
                if (
                    type(include) is not bool
                    or type(missing) is not bool
                    or type(partial) is not int
                    or type(gap) is not int
                    or (include, missing, partial, gap) != _expected_row(fact)
                ):
                    raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
                if not include:
                    continue
                analyzers = _integration_analyzers(it)
                basis.append((it.name, sorted(set(analyzers))))
                incomplete += missing
                if partial:
                    add_gap(_ANALYZER_KINDS[5 if partial == 2 else 1], it.name, "partial")
                if gap == 6:
                    for analyzer in failures:
                        add_gap("analyzer_failed", it.name, (status or "unknown") if missing else "partial", analyzer)
                elif gap:
                    add_gap(_ANALYZER_KINDS[gap], it.name, status or "unknown", analyzers=analyzers)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR) from None
    if native_process_stop_requested():
        raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
    return incomplete, gaps, basis

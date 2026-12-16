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


def _incomplete_integrations(result: ScanResult) -> list[str]:
    complete_statuses = {"enabled", "completed", "passed", "ok"}
    return [
        integration.name
        for integration in result.integrations
        if integration.status.strip().lower() not in complete_statuses and not _inapplicable(integration)
    ]


def _integration_analyzers(integration: IntegrationResult) -> tuple[str, ...]:
    raw = _metadata(integration, "analyzers", "")
    return tuple(name.strip() for name in raw.split(",") if name.strip()) if isinstance(raw, str) else ()


def _analyzer_gaps(result: ScanResult) -> list[dict[str, object]]:
    """Expose unavailable analyzer coverage without treating it as a pass."""

    complete_statuses = {"enabled", "completed", "passed", "ok"}
    gaps: list[dict[str, object]] = []
    for integration in result.integrations:
        status = integration.status.strip().lower()
        failed_analyzers = _failed_analyzers(integration)
        if _inapplicable(integration):
            continue
        input_coverage = _input_coverage(integration)
        if status in complete_statuses and input_coverage:
            kind = "analyzer_skipped" if input_coverage == 2 else "analyzer_incomplete"
            gaps.append(
                {"id": f"{kind}:{integration.name}", "kind": kind, "name": integration.name, "status": "partial"}
            )
        if status in complete_statuses and not failed_analyzers:
            continue
        kind = {
            "unavailable": "analyzer_unavailable",
            "timed_out": "analyzer_timeout",
            "timeout": "analyzer_timeout",
            "failed": "analyzer_failed",
            "error": "analyzer_failed",
            "skipped": "analyzer_skipped",
        }.get(status, "analyzer_incomplete")
        analyzers = _integration_analyzers(integration)
        if failed_analyzers:
            for analyzer in failed_analyzers:
                gaps.append(
                    {
                        "id": f"analyzer_failed:{integration.name}:{analyzer}",
                        "kind": "analyzer_failed",
                        "name": integration.name,
                        "status": "partial" if status in complete_statuses else status or "unknown",
                        "analyzer": analyzer,
                    }
                )
            continue
        gap: dict[str, object] = {
            "id": f"{kind}:{integration.name}",
            "kind": kind,
            "name": integration.name,
            "status": status or "unknown",
        }
        if analyzers:
            gap["analyzers"] = list(analyzers)
        gaps.append(gap)
    return gaps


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


class NativeAnalyzerAvailabilityError(ValueError):
    """A selected runtime could not provide complete analyzer coverage."""


def analyzer_availability(result: ScanResult) -> tuple[int, list[dict[str, object]], list[tuple[str, list[str]]]]:
    selected = False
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

            def request(
                members: tuple[IntegrationResult, ...] = batch,
                states: tuple[str, ...] = names,
                reported_failures: tuple[tuple[str, ...], ...] = failed,
            ) -> dict[str, object]:
                nonlocal selected
                selected = True
                return {
                    "schema": _ANALYZER_SCHEMA,
                    "rows": [
                        (
                            statuses.get(status, 0),
                            _input_coverage(it),
                            _inapplicable(it),
                            bool(failures),
                        )
                        for it, status, failures in zip(members, states, reported_failures, strict=True)
                    ],
                }

            answer = runtime_answer(
                _ANALYZER_FEATURE, "scanner-analyzer-availability", request, deadline=deadline, output_limit=128 * 1024
            )
            if answer is None and not selected and not native_process_stop_requested():
                return (
                    len(_incomplete_integrations(result)),
                    _analyzer_gaps(result),
                    [
                        (it.name, sorted(set(_integration_analyzers(it))))
                        for it in result.integrations
                        if not _inapplicable(it)
                    ],
                )
            if answer is None or set(answer) != {"schema", "rows"} or answer["schema"] != _ANALYZER_SCHEMA:
                raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
            rows = answer["rows"]
            if (
                not isinstance(rows, list)
                or len(cast(list[object], rows)) != len(batch)
                or time.monotonic() >= deadline
            ):
                raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
            for it, status, failures, row in zip(batch, names, failed, cast(list[object], rows), strict=True):
                if not isinstance(row, list) or len(cast(list[object], row)) != 4:
                    raise NativeAnalyzerAvailabilityError(_ANALYZER_ERROR)
                include, missing, partial, gap = cast(list[object], row)
                applicable = not _inapplicable(it)
                status_code = statuses.get(status, 0)
                incomplete_status = status_code != 1
                expected_partial = _input_coverage(it) if applicable and not incomplete_status else 0
                # Bind the finite reply kind to the request: a nonzero but
                # different label would silently change the public fingerprint.
                expected_gap = 0
                if applicable:
                    if failures:
                        expected_gap = 6
                    elif incomplete_status:
                        expected_gap = status_code - 1 if status_code > 1 else 1
                if (
                    type(include) is not bool
                    or type(missing) is not bool
                    or type(partial) is not int
                    or type(gap) is not int
                    or not 0 <= partial <= 2
                    or not 0 <= gap <= 6
                    or include != applicable
                    or missing != (applicable and incomplete_status)
                    or partial != expected_partial
                    or gap != expected_gap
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

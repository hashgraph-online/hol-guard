"""Bound the two scanner result projections sent to native release comparison."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import cast

from .artifact_graph import ArtifactGraphUnavailableError, public_capability_groups
from .capability_snapshot import valid_snapshot
from .guard.mdm.runtime_request import RequestWithFeatures, runtime_answer
from .release_diff_batch import collect_findings, finding_frames
from .release_diff_native_reply import valid_reply
from .task_coverage import TASK_LABEL, project_task_comparison, task_absence_measured

SCHEMA_VERSION = "release-diff.v1"
_FEATURE = "native-scanner-release-diff-v1"
_TASK_FEATURE = "native-scanner-release-task-coverage-v1"
_WIRE_SCHEMA = "guard.scanner-release-diff.v1"
_MAX_WIRE = 512 * 1024
_MAX_ROWS = 4096
_FIELDS = ("sourceRevision", "releaseVersion", "packageDigest")
_COMPARE_TIMEOUT = 8.0
_GRAPH_TIMEOUT = 2.0
_COMPARE_RESERVE = 3.0
_BATCH_TIMEOUT = 30.0
_MAX_RAW_EVIDENCE_ROWS = 100_000
_DIGEST = re.compile(r"[a-f0-9]{64}")


class _UnrepresentableError(ValueError):
    """An edge case that still needs the historical source-mode formatter."""


def _mapping(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else {}


class _WireBudget:
    def __init__(self) -> None:
        self.rows_left: int = _MAX_ROWS

    def sequence(self, value: object) -> list[object] | None:
        if not isinstance(value, list):
            return None
        result = cast(list[object], value)
        self.take(len(result))
        return result

    def take(self, count: int) -> None:
        self.rows_left -= count
        if self.rows_left < 0:
            raise _UnrepresentableError


def _bounded_json(payload: dict[str, object]) -> str | None:
    chunks: list[str] = []
    size = 0
    for chunk in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_WIRE:
            return None
        chunks.append(chunk)
    return "".join(chunks)


def _string(value: object) -> str | None:
    if isinstance(value, str):
        if len(value) > _MAX_WIRE:
            raise _UnrepresentableError
        return value
    return None


def _number(value: object) -> int | None:
    return value if type(value) is int and -(2**63) <= value < 2**63 else None


def _digest_fact(value: object) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) and _DIGEST.fullmatch(value) else ""


def _finding_rows(payload: Mapping[str, object]) -> list[object]:
    candidates = _mapping(payload.get("universal")).get("findings")
    if not isinstance(candidates, list):
        candidates = payload.get("findings")
    return cast(list[object], candidates) if isinstance(candidates, list) else []


def _finding_row(finding: object) -> dict[str, object] | None:
    item = _mapping(finding)
    rule = _string(item.get("ruleId"))
    severity = _string(item.get("severity"))
    if rule is None or severity is None:
        return None
    line = item.get("lineNumber")
    if isinstance(line, int) and _number(line) is None:
        raise _UnrepresentableError
    return {"rule": rule, "severity": severity, "path": _string(item.get("filePath")), "line": _number(line)}


def _findings(findings: list[object]) -> list[dict[str, object]]:
    return [row for finding in findings if (row := _finding_row(finding)) is not None]


def _evidence(value: object, budget: _WireBudget) -> tuple[list[dict[str, object]] | None, bool]:
    if not isinstance(value, list):
        return None, True
    evidence = cast(list[object], value)
    if len(evidence) > _MAX_RAW_EVIDENCE_ROWS:
        raise _UnrepresentableError
    result: list[dict[str, object]] = []
    permit_public_projection = True
    for entry in evidence:
        item = _mapping(entry)
        if item.get("type") != "behavior":
            continue
        budget.take(1)
        receipts = budget.sequence(item.get("receipts"))
        failed = item.get("verificationPass") is False
        facts = (
            None
            if receipts is None
            else [
                _receipt(cast(Mapping[str, object], row), budget) if isinstance(row, Mapping) else None
                for row in receipts
            ]
        )
        # Preserve the old graph operation's eligibility: do not feed it declarations when
        # discovery already failed. Native comparison independently checks this from facts.
        if failed or any(row and row["stdio"] and not row["complete"] for row in facts or ()):
            permit_public_projection = False
        result.append(
            {
                "verified": item.get("verificationPass") is True,
                "failed": failed,
                "redacted": item.get("redactionState") == "redacted",
                "receipts": facts,
            }
        )
    return result, permit_public_projection


def _receipt(row: Mapping[str, object], budget: _WireBudget) -> dict[str, object]:
    raw_caps = budget.sequence(row.get("capabilities"))
    return {
        "stdio": row.get("transport") == "stdio",
        "complete": row.get("discoveryComplete") is True
        and type(row.get("exitCode", 0)) is int
        and row.get("exitCode", 0) == 0,
        "not_timed_out": row.get("timedOut") is False,
        "redacted": row.get("redacted") is True,
        "tool_capabilities": (
            None if raw_caps is None or not all(isinstance(value, str) for value in raw_caps) else "tools" in raw_caps
        ),
        "inventory": _digest_fact(row.get("toolInventorySha256")),
    }


def _valid_header(payload: Mapping[str, object]) -> bool:
    universal = _mapping(payload.get("universal"))
    artifact = _mapping(universal.get("artifact"))
    decision = _mapping(universal.get("decision"))
    coverage = _mapping(universal.get("coverage"))
    return (
        universal.get("schemaVersion") == "universal-scan-result.v1"
        and artifact.get("artifactKind") in ("plugin", "repository")
        and all(key in artifact for key in (*_FIELDS, "surfaces"))
        and isinstance(decision.get("securityScore"), int)
        and isinstance(coverage.get("coveragePercent"), int)
    )


def _side(
    payload: Mapping[str, object], budget: _WireBudget, *, with_findings: bool = True
) -> tuple[dict[str, object], list[str] | None]:
    u = _mapping(payload.get("universal"))
    artifact = _mapping(u.get("artifact"))
    decision = _mapping(u.get("decision"))
    coverage = _mapping(u.get("coverage"))
    artifact_kind = _string(artifact.get("artifactKind"))
    identity: dict[str, object] = {key: artifact[key] for key in _FIELDS}
    if not all(value is None or isinstance(value, str) for value in identity.values()):
        raise _UnrepresentableError
    # Rust determines comparability; carry only score/coverage/version facts.
    identity["artifactKind"] = artifact_kind
    identity["securityScore"] = _number(decision.get("securityScore"))
    findings = budget.sequence(_finding_rows(payload)) if with_findings else None
    evidence, permit_public_projection = _evidence(u.get("evidence"), budget)
    snapshot = _mapping(u.get("capabilitySnapshot"))
    public_labels = None
    public_observed = None
    if permit_public_projection and valid_snapshot(snapshot):
        declared = cast(list[str], snapshot["declared"])
        public_observed = cast(list[str], snapshot["observed"])
        budget.take(len(declared) + len(public_observed))
        public_labels = sorted(set(declared))
    return (
        {
            "artifact": identity,
            "score_version": _string(decision.get("scoreVersion")),
            "coverage_fingerprint": _digest_fact(coverage.get("coverageFingerprint")) or "",
            "has_fingerprint": "coverageFingerprint" in coverage,
            "coverage_percent": _number(coverage.get("coveragePercent")),
            "findings": _findings(findings or []),
            "evidence": evidence,
            "observed": public_observed,
        },
        public_labels,
    )


def _task_coverage_facts(
    current: Mapping[str, object],
    baseline: Mapping[str, object],
    now: Mapping[str, object],
    old: Mapping[str, object],
) -> dict[str, bool]:
    """Keep receipt hashing and consistency checks local; send only measured absence."""

    def measured(
        absent_report: Mapping[str, object], absent: Mapping[str, object], positive: Mapping[str, object]
    ) -> bool:
        labels = (positive.get("observed"), positive.get("declared"), absent.get("observed"), absent.get("declared"))
        if not all(isinstance(group, list) for group in labels):
            return False
        positive_observed, _, absent_observed, absent_declared = cast(tuple[list[str], ...], labels)
        if (
            TASK_LABEL not in positive_observed
            or "transport:stdio" not in positive_observed
            or TASK_LABEL in absent_observed
            or TASK_LABEL in absent_declared
            or bool(positive_observed) != bool(absent_observed)
        ):
            return False
        universal = _mapping(absent_report.get("universal"))
        return task_absence_measured(
            _mapping(universal.get("capabilitySnapshot")),
            universal.get("evidence"),
            _mapping(universal.get("artifact")),
        )

    return {
        "current_absence": measured(current, now, old),
        "baseline_absence": measured(baseline, old, now),
    }


def _wire(
    current: Mapping[str, object],
    baseline: Mapping[str, object],
    *,
    deadline: float | None = None,
    with_findings: bool = True,
    native_task_coverage: bool = False,
) -> str | None:
    try:
        # Both headers must be acceptable before inspecting any findings or evidence.
        if not _valid_header(current) or not _valid_header(baseline):
            return _bounded_json(
                {
                    "schema": _WIRE_SCHEMA,
                    "current": {"artifact": None},
                    "baseline": {"artifact": None},
                    "projection_unavailable": False,
                }
            )
        budget = _WireBudget()
        now, now_labels = _side(current, budget, with_findings=with_findings)
        old, old_labels = _side(baseline, budget, with_findings=with_findings)
        payload: dict[str, object] = {
            "schema": _WIRE_SCHEMA,
            "current": now,
            "baseline": old,
            "projection_unavailable": False,
        }
        if _bounded_json(payload) is None:
            return None
        if (
            now_labels is not None
            and old_labels is not None
            and now.get("observed") is not None
            and old.get("observed") is not None
        ):
            if sum(map(len, now_labels)) + sum(map(len, old_labels)) > _MAX_WIRE:
                return None
            try:
                if deadline is None:
                    public = public_capability_groups((now_labels, old_labels), snapshot=True)
                else:
                    graph_deadline = min(time.monotonic() + _GRAPH_TIMEOUT, deadline - _COMPARE_RESERVE)
                    if graph_deadline <= time.monotonic():
                        raise ArtifactGraphUnavailableError("No public graph budget remains.")
                    public = public_capability_groups((now_labels, old_labels), snapshot=True, deadline=graph_deadline)
            except ArtifactGraphUnavailableError:
                payload["projection_unavailable"] = True
            else:
                if len(public) == 2:
                    # Use the artifact graph as the sole public-label authority.
                    for side, source, filtered in zip((now, old), (now_labels, old_labels), public, strict=True):
                        side["declared"] = filtered if set(filtered) == set(source) else None
        if native_task_coverage:
            payload["task_coverage"] = _task_coverage_facts(current, baseline, now, old)
        return _bounded_json(payload)
    except (_UnrepresentableError, UnicodeEncodeError):
        pass
    return None


def _filter(groups: Sequence[Sequence[str]], snapshot: bool) -> list[list[str]]:
    return public_capability_groups(groups, snapshot=snapshot)


def _unavailable() -> dict[str, object]:
    identity = {key: None for key in (*_FIELDS, "artifactKind", "securityScore")}
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": "unknown",
        "comparable": False,
        "current": identity,
        "baseline": identity.copy(),
        "scoreChange": None,
        "findings": {"new": [], "resolved": [], "severityChanged": []},
        "capabilities": {"status": "unknown", "added": [], "removed": []},
        "reason": "release_comparison_unavailable",
        "mcpToolInventory": "unknown",
    }


def _native_request(
    request: str | Callable[[], str | None] | RequestWithFeatures,
    deadline: float,
    *,
    on_dispatch: Callable[[], None] | None = None,
) -> dict[str, object] | None:
    reply = runtime_answer(
        _FEATURE,
        "scanner-release-diff",
        request,
        output_limit=_MAX_WIRE * 3,
        deadline=deadline,
        on_dispatch=on_dispatch,
    )
    if reply is not None and not valid_reply(reply):
        raise ValueError("invalid native release comparison")
    return reply


def _batch_requests(current: Mapping[str, object], baseline: Mapping[str, object]) -> Iterator[str]:
    for now, old in finding_frames(_finding_rows(current), _finding_rows(baseline), _finding_row, _MAX_ROWS, _MAX_WIRE):
        # Native handles these counts from complete, disjoint keys without metadata changes.
        stub = {"artifact": {"artifactKind": "plugin"}}
        payload: dict[str, object] = {
            "schema": _WIRE_SCHEMA,
            "current": {**stub, "findings": now},
            "baseline": {**stub, "findings": old},
            "projection_unavailable": False,
        }
        wire = _bounded_json(payload)
        if wire is None:
            raise _UnrepresentableError
        yield wire


def build_release_diff(current: Mapping[str, object], baseline: Mapping[str, object]) -> dict[str, object]:
    """Compare two reports without transferring raw scan envelopes to the runtime."""
    selected = False
    batched = False
    native_task_coverage = False
    start = time.monotonic()
    deadline = start + _COMPARE_TIMEOUT

    def prepare(features: tuple[str, ...]) -> str | None:
        # Only a compatible runtime calls this. Even invalid facts do not fall back.
        nonlocal selected, batched, native_task_coverage
        selected = True
        native_task_coverage = _TASK_FEATURE in features
        wire = _wire(current, baseline, deadline=deadline, native_task_coverage=native_task_coverage)
        if wire is not None:
            return wire
        batched = True
        return _wire(
            current, baseline, deadline=deadline, with_findings=False, native_task_coverage=native_task_coverage
        )

    def mark_dispatched() -> None:
        nonlocal selected
        selected = True

    try:
        reply = _native_request(RequestWithFeatures(prepare), deadline, on_dispatch=mark_dispatched)
        if reply is not None:
            if not batched or reply.get("reason") == "invalid_universal_result":
                return reply if native_task_coverage else project_task_comparison(reply, current, baseline)
            batch_deadline = start + _BATCH_TIMEOUT
            if collect_findings(
                reply,
                _batch_requests(current, baseline),
                lambda request: _native_request(request, batch_deadline),
                deadline=batch_deadline,
            ):
                return reply if native_task_coverage else project_task_comparison(reply, current, baseline)
            return _unavailable()
    except (RecursionError, ValueError):
        return _unavailable()
    if not selected:
        from .release_diff_legacy import build_release_diff as legacy

        return legacy(current, baseline, capability_filter=_filter)
    return _unavailable()

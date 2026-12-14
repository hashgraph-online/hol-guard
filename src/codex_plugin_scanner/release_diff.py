"""Bound the two scanner result projections sent to native release comparison."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from typing import cast

from .artifact_graph import ArtifactGraphUnavailableError, public_capability_groups
from .capabilities import public_observation
from .guard.mdm.runtime_request import runtime_answer

SCHEMA_VERSION = "release-diff.v1"
_FEATURE = "native-scanner-release-diff-v1"
_WIRE_SCHEMA = "guard.scanner-release-diff.v1"
_MAX_WIRE = 512 * 1024
_MAX_ROWS = 4096
_FIELDS = ("sourceRevision", "releaseVersion", "packageDigest")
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
        self.rows_left -= len(result)
        if self.rows_left < 0:
            raise _UnrepresentableError
        return result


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


def _findings(findings: list[object]) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for finding in findings:
        item = _mapping(finding)
        rule = _string(item.get("ruleId"))
        severity = _string(item.get("severity"))
        if rule is None or severity is None:
            continue
        line = item.get("lineNumber")
        if isinstance(line, int) and _number(line) is None:
            raise _UnrepresentableError
        result.append(
            {"rule": rule, "severity": severity, "path": _string(item.get("filePath")), "line": _number(line)}
        )
    return result


def _evidence(value: object, budget: _WireBudget) -> tuple[list[dict[str, object]] | None, bool]:
    evidence = budget.sequence(value)
    if evidence is None:
        return None, True
    result: list[dict[str, object]] = []
    permit_public_projection = True
    for entry in evidence:
        item = _mapping(entry)
        if item.get("type") != "behavior":
            continue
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
        "complete": row.get("discoveryComplete") is True,
        "not_timed_out": row.get("timedOut") is False,
        "redacted": row.get("redacted") is True,
        "tool_capabilities": (
            None if raw_caps is None or not all(isinstance(value, str) for value in raw_caps) else "tools" in raw_caps
        ),
        "inventory": _digest_fact(row.get("toolInventorySha256")),
    }


def _side(payload: Mapping[str, object], budget: _WireBudget) -> tuple[dict[str, object], list[str] | None]:
    u = _mapping(payload.get("universal"))
    artifact = _mapping(u.get("artifact"))
    decision = _mapping(u.get("decision"))
    coverage = _mapping(u.get("coverage"))
    artifact_kind = _string(artifact.get("artifactKind"))
    if (
        u.get("schemaVersion") != "universal-scan-result.v1"
        or artifact_kind not in ("plugin", "repository")
        or not all(key in artifact for key in (*_FIELDS, "surfaces"))
        or not isinstance(decision.get("securityScore"), int)
        or not isinstance(coverage.get("coveragePercent"), int)
    ):
        return {"artifact": None}, None
    identity: dict[str, object] = {key: artifact[key] for key in _FIELDS}
    if not all(value is None or isinstance(value, str) for value in identity.values()):
        raise _UnrepresentableError
    # Rust determines comparability; carry only score/coverage/version facts.
    identity["artifactKind"] = artifact_kind
    identity["securityScore"] = _number(decision.get("securityScore"))
    findings = budget.sequence(u.get("findings"))
    if findings is None:
        findings = budget.sequence(payload.get("findings"))
    evidence, permit_public_projection = _evidence(u.get("evidence"), budget)
    snapshot = _mapping(u.get("capabilitySnapshot"))
    declared = budget.sequence(snapshot.get("declared"))
    observed = budget.sequence(snapshot.get("observed"))
    public_labels = (
        None
        if not permit_public_projection or declared is None
        else sorted({item for item in declared if isinstance(item, str) and item})
    )
    public_observed = None
    if observed is not None and all(map(public_observation, observed)):
        public_observed = cast(list[str], observed)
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


def _wire(current: Mapping[str, object], baseline: Mapping[str, object]) -> str | None:
    try:
        budget = _WireBudget()
        now, now_labels = _side(current, budget)
        old, old_labels = _side(baseline, budget)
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
                public = public_capability_groups((now_labels, old_labels), snapshot=True)
            except ArtifactGraphUnavailableError:
                payload["projection_unavailable"] = True
            else:
                if len(public) == 2:
                    # Use the artifact graph as the sole public-label authority.
                    for side, source, filtered in zip((now, old), (now_labels, old_labels), public, strict=True):
                        side["declared"] = filtered if set(filtered) == set(source) else None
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


def build_release_diff(current: Mapping[str, object], baseline: Mapping[str, object]) -> dict[str, object]:
    """Compare two reports without transferring raw scan envelopes to the runtime."""
    selected = False

    def prepare() -> str | None:
        # runtime_answer calls this only after discovering a compatible feature.
        nonlocal selected
        selected = True
        return _wire(current, baseline)

    def mark_dispatched() -> None:
        nonlocal selected
        selected = True

    try:
        reply = runtime_answer(
            _FEATURE,
            "scanner-release-diff",
            prepare,
            output_limit=_MAX_WIRE * 3,
            deadline=time.monotonic() + 5.0,
            on_dispatch=mark_dispatched,
        )
    except RecursionError:
        return _unavailable()
    if reply is None and not selected:
        from .release_diff_legacy import build_release_diff as legacy

        return legacy(current, baseline, capability_filter=_filter)
    if (
        reply is None
        or reply.get("schemaVersion") != SCHEMA_VERSION
        or set(reply) - {"reason"}
        != {
            "schemaVersion",
            "status",
            "comparable",
            "current",
            "baseline",
            "scoreChange",
            "findings",
            "capabilities",
            "mcpToolInventory",
        }
    ):
        return _unavailable()
    return reply

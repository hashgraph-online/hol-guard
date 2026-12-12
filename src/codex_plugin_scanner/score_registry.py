"""Canonical universal security-score registry.

The universal result and plugin-release evidence both publish the same score
dimensions.  Keep their version and weights in one place so a release cannot
silently carry a score breakdown from another score revision.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final, cast

from .checks.operational_security import DEPENDENCY_LOCKFILE_CHECK
from .models import ScanResult

SECURITY_SCORE_VERSION: Final = "security-score.v4"
SCORE_DIMENSION_WEIGHTS: Final[dict[str, int]] = {
    "securityBehavior": 30,
    "packageProtocolConformance": 20,
    "sourceDependencyProvenance": 15,
    "runtimeBehavior": 15,
    "maintenanceReliability": 10,
    "transparency": 10,
}
SCORE_DIMENSION_KEYS: Final[tuple[str, ...]] = tuple(SCORE_DIMENSION_WEIGHTS)
_SCORE_DIMENSION_FIELDS: Final[frozenset[str]] = frozenset({"score", "weight", "evidence"})
SOURCE_REVISION_ASSERTED: Final = "source-revision-asserted"
PACKAGE_DIGEST_ASSERTED: Final = "package-digest-asserted"
_SOURCE_REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", re.IGNORECASE)
_PACKAGE_DIGEST = re.compile(r"(?:sha256:)?[a-f0-9]{64}", re.IGNORECASE)


def _has_lockfile_evidence(result: ScanResult) -> bool:
    pending = [result]
    observed = False
    while pending:
        scan = pending.pop()
        pending.extend(scan.plugin_results)
        for category in scan.categories:
            for check in category.checks:
                if check.name == DEPENDENCY_LOCKFILE_CHECK and check.applicable:
                    if not (check.passed and check.completed):
                        return False
                    observed = True
    return observed


def collect_provenance_signals(
    result: ScanResult, source_revision: str | None, package_digest: str | None
) -> tuple[str, ...]:
    """Record supplied identifiers and observed dependency controls for scoring."""

    return tuple(
        label
        for label, observed in (
            (SOURCE_REVISION_ASSERTED, source_revision and _SOURCE_REVISION.fullmatch(source_revision)),
            (PACKAGE_DIGEST_ASSERTED, package_digest and _PACKAGE_DIGEST.fullmatch(package_digest)),
            ("lockfiles", _has_lockfile_evidence(result)),
        )
        if observed
    )


def validate_score_dimensions(
    score_dimensions: Mapping[str, object] | None,
) -> dict[str, dict[str, int | str]] | None:
    """Validate and normalize a complete universal score breakdown.

    A missing breakdown remains optional for callers that do not have scanner
    output. An explicitly supplied empty or malformed mapping is rejected.
    Once supplied, the breakdown must contain every canonical dimension with
    the current registry weight and the complete public record shape.
    """

    if score_dimensions is None:
        return None
    expected_keys = set(SCORE_DIMENSION_KEYS)
    if set(score_dimensions) != expected_keys:
        raise ValueError("score_dimensions must contain exactly the canonical dimensions")

    validated: dict[str, dict[str, int | str]] = {}
    for key in SCORE_DIMENSION_KEYS:
        value = score_dimensions[key]
        if not isinstance(value, Mapping):
            raise ValueError(f"score_dimensions[{key!r}] must be an object")
        typed_value = cast(Mapping[str, object], value)
        if len(typed_value) != len(_SCORE_DIMENSION_FIELDS) or any(
            field not in typed_value for field in _SCORE_DIMENSION_FIELDS
        ):
            raise ValueError(f"score_dimensions[{key!r}] must contain score, weight, and evidence")
        dimension_score = typed_value["score"]
        dimension_weight = typed_value["weight"]
        dimension_evidence = typed_value["evidence"]
        if isinstance(dimension_score, bool) or not isinstance(dimension_score, int) or not 0 <= dimension_score <= 100:
            raise ValueError(f"score_dimensions[{key!r}].score must be an integer from 0 to 100")
        if dimension_weight != SCORE_DIMENSION_WEIGHTS[key]:
            raise ValueError(
                f"score_dimensions[{key!r}].weight must be {SCORE_DIMENSION_WEIGHTS[key]} for {SECURITY_SCORE_VERSION}"
            )
        if isinstance(dimension_weight, bool) or not isinstance(dimension_weight, int):
            raise ValueError(f"score_dimensions[{key!r}].weight must be an integer")
        if not isinstance(dimension_evidence, str) or not dimension_evidence.strip():
            raise ValueError(f"score_dimensions[{key!r}].evidence must be a non-empty string")
        validated[key] = {
            "score": dimension_score,
            "weight": dimension_weight,
            "evidence": dimension_evidence.strip()[:64],
        }
    return validated


__all__ = [
    "SCORE_DIMENSION_KEYS",
    "SCORE_DIMENSION_WEIGHTS",
    "SECURITY_SCORE_VERSION",
    "validate_score_dimensions",
]

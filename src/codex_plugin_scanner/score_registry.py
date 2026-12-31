"""Canonical universal security-score registry.

The universal result and plugin-release evidence both publish the same score
dimensions.  Keep their version and weights in one place so a release cannot
silently carry a score breakdown from another score revision.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Final, TypedDict, cast

from .checks.operational_security import DEPENDENCY_LOCKFILE_CHECK
from .models import ScanResult, Severity
from .score_decision import DecisionFacts, DecisionProjection, project_decision

SECURITY_SCORE_VERSION: Final = "security-score.v4"
RELEASE_SCORE_VERSION: Final = "security-score.v5"


@dataclass(frozen=True, slots=True)
class ReleaseFacts:
    """Derived from two complete scans in the release verifier, never a submitted score."""

    new_findings: int
    previous_points: int
    current_points: int
    available: int
    changed: bool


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


class ScoreCoverage(TypedDict):
    """Counts and evidence collected before scoring."""

    applicableCheckCount: int
    completedCheckCount: int
    integrationCount: int
    incompleteIntegrationCount: int
    pointsCovered: int
    pointsAvailable: int
    coveragePercent: int
    checkCoveragePercent: int
    coverageFingerprint: str
    analyzerGapCount: int
    analyzerGaps: list[dict[str, object]]


def _v4_dimension_rows(
    *,
    effective_score: int,
    coverage: ScoreCoverage,
    has_identity: bool,
    provenance_signals: tuple[str, ...],
    runtime_verified: bool,
) -> dict[str, dict[str, int | str]]:
    values = {
        "securityBehavior": max(0, min(100, effective_score)),
        "packageProtocolConformance": coverage["coveragePercent"],
        "sourceDependencyProvenance": len(provenance_signals) * 25,
        "runtimeBehavior": 100 if runtime_verified else 0,
        # Integration completion belongs to coverage. Maintenance needs its own evidence.
        "maintenanceReliability": 0,
        "transparency": 100 if has_identity else 50,
    }
    evidence = {
        "securityBehavior": "static-findings",
        "packageProtocolConformance": "coverage",
        "sourceDependencyProvenance": "+".join(provenance_signals) or "no-provenance-evidence",
        "runtimeBehavior": "behavior-receipt" if runtime_verified else "no-behavior-receipt",
        "maintenanceReliability": "no-maintenance-evidence",
        "transparency": "redacted-evidence",
    }
    return {
        name: {"score": values[name], "weight": weight, "evidence": evidence[name]}
        for name, weight in SCORE_DIMENSION_WEIGHTS.items()
    }


def _v4_total(dimensions: dict[str, dict[str, int | str]], blocked: bool, high_risk: bool) -> tuple[int, list[str]]:
    points = sum(int(dimensions[name]["score"]) * weight for name, weight in SCORE_DIMENSION_WEIGHTS.items())
    if blocked:
        return 0, ["score_capped_blocked"]
    weighted_score = round(points / 100)
    if high_risk:
        return min(weighted_score, 69), ["score_capped_high_risk"]
    return weighted_score, []


def _legacy_score_dimensions(
    *,
    effective_score: int,
    coverage: ScoreCoverage,
    has_identity: bool,
    provenance_signals: tuple[str, ...],
    runtime_verified: bool,
    critical_findings: int,
    high_findings: int,
    policy_pass: bool,
) -> tuple[dict[str, dict[str, int | str]], int, list[str]]:
    rows = _v4_dimension_rows(
        effective_score=effective_score,
        coverage=coverage,
        has_identity=has_identity,
        provenance_signals=provenance_signals,
        runtime_verified=runtime_verified,
    )
    total, reasons = _v4_total(rows, critical_findings > 0 or not policy_pass, high_findings > 0)
    return rows, total, reasons


class NativeScoreDimensionsUnavailableError(ValueError):
    """A selected runtime did not produce a public score breakdown."""


def _score_dimensions(
    *,
    effective_score: int,
    coverage: ScoreCoverage,
    has_identity: bool,
    provenance_signals: tuple[str, ...],
    runtime_verified: bool,
    critical_findings: int,
    high_findings: int,
    policy_pass: bool,
    decision_facts: DecisionFacts,
    release: ReleaseFacts | None = None,
) -> tuple[dict[str, dict[str, int | str]], int, DecisionProjection]:
    from .guard.mdm.runtime_request import RequestWithFeatures, runtime_answer

    selected = False
    selected_decision = False
    version = RELEASE_SCORE_VERSION if release is not None else SECURITY_SCORE_VERSION
    error = "native_scanner_score_dimensions_unavailable"
    if release is not None and (
        type(release) is not ReleaseFacts
        or type(release.changed) is not bool
        or any(
            type(v) is not int or not 0 <= v <= 0xFFFFFFFF
            for v in (release.available, release.current_points, release.previous_points, release.new_findings)
        )
        or not 0 < release.available == coverage["pointsAvailable"]
        or release.current_points != coverage["pointsCovered"]
        or max(release.current_points, release.previous_points) > release.available
        or round(100 * release.current_points / release.available) != coverage["coveragePercent"]
        or not 0 < coverage["completedCheckCount"] == coverage["applicableCheckCount"]
        or coverage["incompleteIntegrationCount"]
        or coverage["analyzerGapCount"]
        or SOURCE_REVISION_ASSERTED not in provenance_signals
        or PACKAGE_DIGEST_ASSERTED not in provenance_signals
        or runtime_verified
    ):
        raise NativeScoreDimensionsUnavailableError(error)

    def request(features: tuple[str, ...]) -> dict[str, object]:
        nonlocal selected, selected_decision
        selected = True
        selected_decision = "native-scanner-score-decision-v1" in features and decision_facts["freshness"] in {
            "fresh",
            "stale",
            "unknown",
        }
        return {
            "schema": "guard.scanner-score-dimensions.v1",
            "score_version": version,
            **({"release": asdict(release)} if release is not None else {}),
            "effective_score": max(0, min(100, effective_score)),
            "coverage": coverage["coveragePercent"],
            "revision": SOURCE_REVISION_ASSERTED in provenance_signals,
            "digest": PACKAGE_DIGEST_ASSERTED in provenance_signals,
            "lockfile": "lockfiles" in provenance_signals,
            "runtime_verified": runtime_verified,
            "critical": critical_findings > 0,
            "high": high_findings > 0,
            "policy_pass": policy_pass,
            **({"decision": decision_facts} if selected_decision else {}),
        }

    def expected_decision(reasons: list[str]) -> DecisionProjection:
        return project_decision(
            decision_facts,
            effective_score=effective_score,
            coverage=coverage["coveragePercent"],
            revision=SOURCE_REVISION_ASSERTED in provenance_signals,
            digest=PACKAGE_DIGEST_ASSERTED in provenance_signals,
            runtime_verified=runtime_verified,
            critical=critical_findings > 0,
            high=high_findings > 0,
            policy_pass=policy_pass,
            release=release is not None,
            score_reasons=reasons,
        )

    try:
        reply = runtime_answer(
            "native-scanner-score-dimensions-v1",
            "scanner-score-dimensions",
            RequestWithFeatures(request),
            output_limit=4096,
            deadline=time.monotonic() + 5.0,
        )
    except (OSError, ValueError, RuntimeError, TypeError):
        raise NativeScoreDimensionsUnavailableError(error) from None
    if reply is None and not selected and release is None:
        # The standalone scanner wheel and older peers still publish reports.
        dimensions, total, reasons = _legacy_score_dimensions(
            effective_score=effective_score,
            coverage=coverage,
            has_identity=has_identity,
            provenance_signals=provenance_signals,
            runtime_verified=runtime_verified,
            critical_findings=critical_findings,
            high_findings=high_findings,
            policy_pass=policy_pass,
        )
        return dimensions, total, expected_decision(reasons)
    if (
        reply is None
        or set(reply)
        != {
            "schema",
            "scoreVersion",
            "scoreDimensions",
            "weightedScore",
            "reasonCodes",
            *({"decision"} if selected_decision else set()),
        }
        or reply["schema"] != "guard.scanner-score-dimensions.v1"
        or reply["scoreVersion"] != version
    ):
        raise NativeScoreDimensionsUnavailableError(error)
    weighted = reply["weightedScore"]
    dimensions = reply["scoreDimensions"]
    reasons = reply["reasonCodes"]
    if (
        not isinstance(weighted, int)
        or isinstance(weighted, bool)
        or not 0 <= weighted <= 100
        or not isinstance(dimensions, dict)
        or not isinstance(reasons, list)
    ):
        raise NativeScoreDimensionsUnavailableError(error)
    try:
        typed_dimensions = cast(dict[str, object], dimensions)
        validated = validate_score_dimensions(typed_dimensions)
    except ValueError:
        raise NativeScoreDimensionsUnavailableError(error) from None
    if validated is None or any(typed_dimensions[key] != row for key, row in validated.items()):
        raise NativeScoreDimensionsUnavailableError(error)
    # Reject conflicting native replies. Never substitute a locally repaired score.
    expected = _v4_dimension_rows(
        effective_score=effective_score,
        coverage=coverage,
        has_identity=has_identity,
        provenance_signals=provenance_signals,
        runtime_verified=runtime_verified,
    )
    if release is not None:
        stable = (
            release.changed
            and release.new_findings == 0
            and release.current_points >= release.previous_points
            and not critical_findings
            and not high_findings
            and policy_pass
        )
        expected["maintenanceReliability"] = {
            "score": 25 if stable else 0,
            "weight": SCORE_DIMENSION_WEIGHTS["maintenanceReliability"],
            "evidence": "release-static-nonregression" if stable else "release-static-comparison",
        }
    if validated != expected:
        raise NativeScoreDimensionsUnavailableError(error)
    total, expected_reasons = _v4_total(validated, critical_findings > 0 or not policy_pass, high_findings > 0)
    if weighted != total or reasons != expected_reasons:
        raise NativeScoreDimensionsUnavailableError(error)
    decision = expected_decision(expected_reasons)
    if selected_decision:
        native_decision = reply["decision"]
        if native_decision != decision:
            raise NativeScoreDimensionsUnavailableError(error)
        decision = cast(DecisionProjection, native_decision)
    return validated, weighted, decision


def evaluate_security_score(
    result: ScanResult,
    *,
    security_result: ScanResult | None,
    coverage: ScoreCoverage,
    source_revision: str | None,
    package_digest: str | None,
    raw_score: int,
    effective_score: int,
    policy_pass: bool,
    verify_pass: bool,
    runtime_verified: bool,
    freshness: str,
    release: ReleaseFacts | None = None,
) -> dict[str, object]:
    """Apply the versioned scoring rules to collected evidence, independent of eligibility."""
    decision_result = security_result or result
    incomplete_integrations = coverage["incompleteIntegrationCount"] > 0
    critical_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.CRITICAL)
    high_findings = sum(1 for finding in decision_result.findings if finding.severity is Severity.HIGH)
    provenance_signals = collect_provenance_signals(decision_result, source_revision, package_digest)
    has_revision = SOURCE_REVISION_ASSERTED in provenance_signals
    has_digest = PACKAGE_DIGEST_ASSERTED in provenance_signals
    has_identity = has_revision or has_digest
    completed = coverage["completedCheckCount"]
    checks_complete = 0 < completed == coverage["applicableCheckCount"]
    if not completed:
        # Keep the input score for diagnostics without awarding unsupported static points.
        effective_score = 0
    decision_facts: DecisionFacts = {
        "checks_complete": checks_complete,
        "incomplete_integrations": incomplete_integrations,
        "analyzer_complete": coverage["analyzerGapCount"] == 0,
        "analyzer_gaps": coverage["analyzerGapCount"] > 0,
        "verify_pass": bool(verify_pass),
        "freshness": freshness,
        "repository_policy": security_result is not None and security_result.findings != result.findings,
    }
    score_dimensions, security_score, decision = _score_dimensions(
        effective_score=effective_score,
        coverage=coverage,
        has_identity=has_identity,
        provenance_signals=provenance_signals,
        runtime_verified=runtime_verified,
        critical_findings=critical_findings,
        high_findings=high_findings,
        policy_pass=policy_pass,
        decision_facts=decision_facts,
        release=release,
    )

    return {
        "safetyGate": decision["safetyGate"],
        "securityScore": effective_score,
        "weightedScore": security_score,
        "rawSecurityScore": raw_score,
        "scoreVersion": RELEASE_SCORE_VERSION if release is not None else SECURITY_SCORE_VERSION,
        "scoreDimensions": score_dimensions,
        "confidence": decision["confidence"],
        "freshness": decision["freshness"],
        "tier": decision["tier"],
        "reasonCodes": decision["reasonCodes"],
    }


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
    "ScoreCoverage",
    "evaluate_security_score",
    "validate_score_dimensions",
]

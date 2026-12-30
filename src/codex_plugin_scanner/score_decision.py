"""Finite report decision facts and compatibility binding for native score reports."""

from __future__ import annotations

from typing import TypedDict


class DecisionFacts(TypedDict):
    checks_complete: bool
    incomplete_integrations: bool
    analyzer_complete: bool
    analyzer_gaps: bool
    verify_pass: bool
    freshness: str
    repository_policy: bool


class DecisionProjection(TypedDict):
    safetyGate: str
    confidence: str
    freshness: str
    tier: str
    reasonCodes: list[str]


def project_decision(
    facts: DecisionFacts,
    *,
    effective_score: int,
    coverage: int,
    revision: bool,
    digest: bool,
    runtime_verified: bool,
    critical: bool,
    high: bool,
    policy_pass: bool,
    release: bool,
    score_reasons: list[str],
) -> DecisionProjection:
    """Previous-peer materializer and exact validation of the selected native decision."""
    has_identity = revision or digest
    complete = facts["checks_complete"] and not facts["incomplete_integrations"] and facts["analyzer_complete"]
    freshness = facts["freshness"]
    confidence = "medium" if has_identity else "low"
    if revision and digest and runtime_verified and complete and freshness == "fresh":
        confidence = "high"

    if critical or not policy_pass:
        gate, tier = "blocked", "blocked"
    elif freshness == "stale" or high or not complete or not facts["verify_pass"]:
        gate, tier = "review", "reviewed"
    elif confidence == "high" and min(effective_score, coverage) >= 90:
        gate, tier = "pass", "verified"
    else:
        gate, tier = "pass", "reviewed"

    reasons: list[str] = []
    if critical:
        reasons.append("critical_finding")
    if not policy_pass:
        reasons.append("policy_failed")
    if high:
        reasons.append("high_finding")
    if facts["incomplete_integrations"]:
        reasons.append("incomplete_integration")
    elif facts["analyzer_gaps"]:
        reasons.append("analyzer_coverage_incomplete")
    if not facts["checks_complete"]:
        reasons.append("check_coverage_incomplete")
    if not has_identity:
        reasons.append("source_identity_missing")
    elif not facts["incomplete_integrations"]:
        reasons.append("source_identity_asserted")
    if not facts["verify_pass"]:
        reasons.append("runtime_not_observed" if release else "verification_failed")
    if runtime_verified:
        reasons.append("behavior_evidence_verified")
    if freshness == "stale":
        reasons.append("evidence_stale")
    elif freshness == "unknown":
        reasons.append("evidence_freshness_unknown")
    reasons.extend(score_reasons)
    if facts["repository_policy"]:
        reasons.append("repository_policy_applied")
    if not reasons:
        reasons.append("static_checks_complete")
    return {"safetyGate": gate, "confidence": confidence, "freshness": freshness, "tier": tier, "reasonCodes": reasons}

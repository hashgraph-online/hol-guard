"""Finite report decision facts and compatibility binding for native score reports."""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from typing import TypedDict, cast


class _ScoreContract(TypedDict):
    versions: dict[str, str]
    dimensions: list[tuple[str, int]]
    evidence: dict[str, str]
    reason_order: list[str]
    reason_caps: list[str]
    reason_tail: list[str]


def _contract() -> _ScoreContract:
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/scanner/public-score-contract.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(8193).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != "08437a8b8258679005f234e82ad67e3abddca0a74bdfebb0efdb5c5f19c19122":
        raise ValueError("Public score contract digest mismatch.")
    return cast(_ScoreContract, json.loads(raw))


SCORE_CONTRACT = _contract()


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

    conditions = (
        critical,
        not policy_pass,
        high,
        facts["incomplete_integrations"],
        not facts["incomplete_integrations"] and facts["analyzer_gaps"],
        not facts["checks_complete"],
        not has_identity,
        has_identity and not facts["incomplete_integrations"],
        not facts["verify_pass"] and release,
        not facts["verify_pass"] and not release,
        runtime_verified,
        freshness == "stale",
        freshness == "unknown",
    )
    reasons = [reason for reason, enabled in zip(SCORE_CONTRACT["reason_order"], conditions, strict=True) if enabled]
    reasons.extend(score_reasons)
    if facts["repository_policy"]:
        reasons.append(SCORE_CONTRACT["reason_tail"][0])
    if not reasons:
        reasons.append(SCORE_CONTRACT["reason_tail"][1])
    return {"safetyGate": gate, "confidence": confidence, "freshness": freshness, "tier": tier, "reasonCodes": reasons}

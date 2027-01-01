"""Preserve the public score registry and ordering across the data handoff."""

from __future__ import annotations

import hashlib
import itertools
import json
from typing import cast

from codex_plugin_scanner import score_registry as score
from codex_plugin_scanner.score_decision import DecisionFacts, project_decision


def test_historical_score_dimension_matrix():
    rows = []
    for effective, coverage, identity, revision, digest, lock, runtime, gate in itertools.product(
        (0, 1, 69, 99, 100), (0, 1, 50, 99, 100), *((False, True),) * 5, range(3)
    ):
        signals = tuple(
            label
            for present, label in (
                (revision, score.SOURCE_REVISION_ASSERTED),
                (digest, score.PACKAGE_DIGEST_ASSERTED),
                (lock, "lockfiles"),
            )
            if present
        )
        report = score._v4_dimension_rows(
            effective_score=effective,
            coverage=cast(score.ScoreCoverage, {"coveragePercent": coverage}),
            has_identity=identity,
            provenance_signals=signals,
            runtime_verified=runtime,
        )
        rows.append((report, score._v4_total(report, gate == 1, gate == 2)))
    assert len(rows) == 2400
    encoded = json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode()
    assert hashlib.sha256(encoded).hexdigest() == "834d2d2f4c22c7a19c79afd0b5aab8d2bb00d0680c7e5f42276d7e5b4c8508a5"


def test_historical_score_decision_matrix():
    digest = hashlib.sha256()
    count = 0
    for (
        effective,
        coverage,
        freshness,
        checks,
        incomplete,
        complete,
        gaps,
        verify,
        repo,
        revision,
        package,
        runtime,
        critical,
        high,
        policy,
    ) in itertools.product((89, 100), (50, 100), ("fresh", "stale", "unknown"), *((False, True),) * 12):
        facts: DecisionFacts = {
            "checks_complete": checks,
            "incomplete_integrations": incomplete,
            "analyzer_complete": complete,
            "analyzer_gaps": gaps,
            "verify_pass": verify,
            "freshness": freshness,
            "repository_policy": repo,
        }
        reasons = []
        if critical or not policy:
            reasons.append("score_capped_blocked")
        elif high:
            reasons.append("score_capped_high_risk")
        report = project_decision(
            facts,
            effective_score=effective,
            coverage=coverage,
            revision=revision,
            digest=package,
            runtime_verified=runtime,
            critical=critical,
            high=high,
            policy_pass=policy,
            release=False,
            score_reasons=reasons,
        )
        digest.update(json.dumps(report, separators=(",", ":")).encode() + b"\n")
        count += 1
    assert count == 49152
    assert digest.hexdigest() == "3a204ff247a38eacad1cdf31443874de476e077b29ebc86ae682062577165ce1"

"""The selected score runtime owns the complete bound report decision with prior wire parity."""

from __future__ import annotations

import pytest

from codex_plugin_scanner import score_registry
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.models import ScanResult
from tests.test_native_score_dimensions import _valid_score_reply


@pytest.mark.parametrize(
    "mode",
    [
        "hostless",
        "prior",
        "selected",
        "forged_gate",
        "forged_tier",
        "forged_confidence",
        "forged_freshness",
        "forged_reasons",
        "missing_decision",
        "no_reply",
    ],
)
def test_full_native_decision_is_bound_to_original_score_evidence(monkeypatch, mode: str) -> None:
    result = ScanResult(100, "A", (), "2026-12-30T00:00:00Z", "synthetic")
    coverage: score_registry.ScoreCoverage = {
        "applicableCheckCount": 2,
        "completedCheckCount": 2,
        "integrationCount": 0,
        "incompleteIntegrationCount": 0,
        "pointsCovered": 100,
        "pointsAvailable": 100,
        "coveragePercent": 100,
        "checkCoveragePercent": 100,
        "coverageFingerprint": "c" * 64,
        "analyzerGapCount": 0,
        "analyzerGaps": [],
    }
    kwargs = dict(
        security_result=None,
        coverage=coverage,
        source_revision="a" * 40,
        package_digest="b" * 64,
        raw_score=100,
        effective_score=100,
        policy_pass=True,
        verify_pass=False,
        runtime_verified=False,
        freshness="fresh",
    )
    with monkeypatch.context() as prior:
        prior.setattr(runtime_request, "runtime_answer", lambda *a, **k: None)
        expected = score_registry.evaluate_security_score(result, **kwargs)
    calls = []
    feature_name = "native-scanner-score-dimensions-v1"
    decision_feature = "native-scanner-score-decision-v1"

    def transport(feature, command, builder, **opts):
        calls.append(feature)
        assert command == "scanner-score-dimensions"
        assert feature == feature_name
        assert isinstance(builder, runtime_request.RequestWithFeatures)
        if mode == "hostless":
            return None
        current = mode != "prior"
        facts = builder.build((feature, decision_feature) if current else (feature,))
        assert isinstance(facts, dict)
        assert ("decision" in facts) == current
        assert "synthetic" not in str(facts) and "a" * 40 not in str(facts) and "b" * 64 not in str(facts)
        if mode == "no_reply":
            return None
        reply = _valid_score_reply(facts)
        if current and mode != "missing_decision":
            reply["decision"] = {
                key: expected[key] for key in ("safetyGate", "tier", "confidence", "freshness", "reasonCodes")
            }
            mutations = {
                "forged_gate": ("safetyGate", "pass"),
                "forged_tier": ("tier", "verified"),
                "forged_confidence": ("confidence", "high"),
                "forged_freshness": ("freshness", "unknown"),
                "forged_reasons": ("reasonCodes", ["static_checks_complete"]),
            }
            if mode in mutations:
                key, value = mutations[mode]
                reply["decision"][key] = value
        return reply

    monkeypatch.setattr(runtime_request, "runtime_answer", transport)
    if mode in {"hostless", "prior", "selected"}:
        assert score_registry.evaluate_security_score(result, **kwargs) == expected
    else:
        with pytest.raises(score_registry.NativeScoreDimensionsUnavailableError):
            score_registry.evaluate_security_score(result, **kwargs)
    assert calls == [feature_name]

//! Public score decision projection; no admission, credential or command authority.
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Freshness {
    Fresh,
    Stale,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecisionFacts {
    pub(super) checks_complete: bool,
    pub(super) incomplete_integrations: bool,
    pub(super) analyzer_complete: bool,
    pub(super) analyzer_gaps: bool,
    pub(super) verify_pass: bool,
    pub(super) freshness: Freshness,
    pub(super) repository_policy: bool,
}

pub(super) struct ScoreFacts {
    pub(super) effective_score: u8,
    pub(super) coverage: u8,
    pub(super) revision: bool,
    pub(super) digest: bool,
    pub(super) runtime_verified: bool,
    pub(super) critical: bool,
    pub(super) high: bool,
    pub(super) policy_pass: bool,
    pub(super) release: bool,
}

pub(super) fn project(
    input: &DecisionFacts,
    score: &ScoreFacts,
    score_reason: Option<&'static str>,
) -> Value {
    let has_identity = score.revision || score.digest;
    let coverage_complete =
        input.checks_complete && !input.incomplete_integrations && input.analyzer_complete;
    let fresh = matches!(input.freshness, Freshness::Fresh);
    let stale = matches!(input.freshness, Freshness::Stale);
    let confidence =
        if score.revision && score.digest && score.runtime_verified && coverage_complete && fresh {
            "high"
        } else if has_identity {
            "medium"
        } else {
            "low"
        };
    let (gate, tier) = if score.critical || !score.policy_pass {
        ("blocked", "blocked")
    } else if stale || score.high || !coverage_complete || !input.verify_pass {
        ("review", "reviewed")
    } else if confidence == "high" && score.effective_score.min(score.coverage) >= 90 {
        ("pass", "verified")
    } else {
        ("pass", "reviewed")
    };
    let freshness = match input.freshness {
        Freshness::Fresh => "fresh",
        Freshness::Stale => "stale",
        Freshness::Unknown => "unknown",
    };
    let mut reasons = Vec::new();
    if score.critical {
        reasons.push("critical_finding");
    }
    if !score.policy_pass {
        reasons.push("policy_failed");
    }
    if score.high {
        reasons.push("high_finding");
    }
    if input.incomplete_integrations {
        reasons.push("incomplete_integration");
    } else if input.analyzer_gaps {
        reasons.push("analyzer_coverage_incomplete");
    }
    if !input.checks_complete {
        reasons.push("check_coverage_incomplete");
    }
    if !has_identity {
        reasons.push("source_identity_missing");
    } else if !input.incomplete_integrations {
        reasons.push("source_identity_asserted");
    }
    if !input.verify_pass {
        reasons.push(if score.release {
            "runtime_not_observed"
        } else {
            "verification_failed"
        });
    }
    if score.runtime_verified {
        reasons.push("behavior_evidence_verified");
    }
    if stale {
        reasons.push("evidence_stale");
    } else if !fresh {
        reasons.push("evidence_freshness_unknown");
    }
    reasons.extend(score_reason);
    if input.repository_policy {
        reasons.push("repository_policy_applied");
    }
    if reasons.is_empty() {
        reasons.push("static_checks_complete");
    }
    json!({"safetyGate":gate,"confidence":confidence,"freshness":freshness,"tier":tier,"reasonCodes":reasons})
}

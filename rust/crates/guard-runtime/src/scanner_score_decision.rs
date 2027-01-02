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
    contract: &'static super::ScoreContract,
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
    let conditions = [
        score.critical,
        !score.policy_pass,
        score.high,
        input.incomplete_integrations,
        !input.incomplete_integrations && input.analyzer_gaps,
        !input.checks_complete,
        !has_identity,
        has_identity && !input.incomplete_integrations,
        !input.verify_pass && score.release,
        !input.verify_pass && !score.release,
        score.runtime_verified,
        stale,
        !fresh && !stale,
    ];
    let mut reasons: Vec<&str> = contract
        .reason_order
        .iter()
        .zip(conditions)
        .filter_map(|(reason, enabled)| enabled.then_some(reason.as_str()))
        .collect();
    reasons.extend(score_reason);
    if input.repository_policy {
        reasons.push(&contract.reason_tail[0]);
    }
    if reasons.is_empty() {
        reasons.push(&contract.reason_tail[1]);
    }
    json!({"safetyGate":gate,"confidence":confidence,"freshness":freshness,"tier":tier,"reasonCodes":reasons})
}

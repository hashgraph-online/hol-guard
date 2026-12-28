//! What an Always allow on held text covers beside the exact call (PRD section 14).
//!
//! The exact call is saved like every other review's. A hold is about a pair of places or about a
//! site, so its Always allow is also saved under a key that stands for that:
//!
//! | Held for                          | The key covers                        |
//! | --------------------------------- | ------------------------------------- |
//! | private text on its way to a site | text from that place to that site     |
//! | an unknown random part            | addresses the agent writes on the site |
//! | many addresses of the agent's own | the same, on the site                 |
//!
//! Guard's own sentence names the pair or the site and never the text, and there is one sentence
//! for each. So the key is a digest of that sentence, and a review carries all it takes.

use guard_command::browser_leak_check::LeakFinding;
use guard_contracts::ApprovalResolutionPlanApprovalV1;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::browser_leak::{is_quiet, sentence, REASON_CODE, UNNAMED_PAGE};

/// The envelope field that names the key.
pub(crate) const FIELD: &str = "browser_leaving";
/// The envelope field that marks a step Guard held without asking anyone.
pub(crate) const HELD_FIELD: &str = "browser_held";
const PREFIX: &str = "browser-leaving:v1:";

/// The key for `finding`. Text of a page Guard could not name has none: such pages have nothing
/// in common but that.
pub(crate) fn of(finding: &LeakFinding) -> Option<String> {
    of_sentence(&finding.reason())
}

/// The key for a review Guard gave this reason, when the review is for text that is leaving.
pub(crate) fn of_review(code: &str, reason: &str) -> Option<String> {
    (code == REASON_CODE)
        .then(|| of_sentence(sentence(reason)))
        .flatten()
}

fn of_sentence(sentence: &str) -> Option<String> {
    (!sentence.is_empty() && !sentence.contains(UNNAMED_PAGE)).then(|| {
        let digest = hex::encode(Sha256::digest(sentence.as_bytes()));
        format!("{PREFIX}{digest}")
    })
}

fn valid(key: &str) -> bool {
    key.strip_prefix(PREFIX).is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Says in a review's `envelope` when the step was held without asking.
pub(crate) fn mark_held(envelope: &mut Map<String, Value>, code: &str, reason: &str) {
    if is_quiet(code, reason) {
        envelope.insert(HELD_FIELD.to_owned(), json!(true));
    }
}

/// Names the key in a review's `envelope`, which already names the exact call.
pub(crate) fn name_in(envelope: &mut Map<String, Value>, code: &str, reason: &str) {
    if let Some(key) = of_review(code, reason) {
        envelope.insert(FIELD.to_owned(), json!(key));
    }
}

/// Says in a hook review's `envelope` what `result` is about: whether the step was held without
/// asking, and the key of what would leave when the review is for one `exact` call.
pub(crate) fn describe(
    envelope: &mut Map<String, Value>,
    result: &Map<String, Value>,
    exact: bool,
) {
    let said = |key: &str| result.get(key).and_then(Value::as_str).unwrap_or_default();
    mark_held(envelope, said("reason_code"), said("reason"));
    if exact {
        name_in(envelope, said("reason_code"), said("reason"));
    }
}

/// Added to a card's reason when the person's own request names the site (SBP-T057).
pub(crate) const REQUESTED_SITE: &str = " Your request names this site.";

/// The same for a queued relay `item`. One that names no exact call offers no Always allow.
/// The review says what would leave, which the tool's own description cannot.
pub(crate) fn name_in_item(item: &mut Map<String, Value>, code: &str, reason: &str) {
    if code == REASON_CODE {
        item.insert("risk_summary".to_owned(), json!(reason));
    } else if reason.ends_with(REQUESTED_SITE) {
        if let Some(Value::String(summary)) = item.get_mut("risk_summary") {
            if !summary.ends_with(REQUESTED_SITE) {
                summary.push_str(REQUESTED_SITE);
            }
        }
    }
    if let Some(Value::Object(envelope)) = item.get_mut("action_envelope_json") {
        mark_held(envelope, code, reason);
        name_in(envelope, code, reason);
    }
}

/// The Always allow that one on this review also saves, or null when the answer saves nothing or
/// the review names no key.
pub(crate) fn decision(approval: &ApprovalResolutionPlanApprovalV1, saved: bool) -> Value {
    let key = approval
        .envelope
        .as_ref()
        .and_then(|envelope| envelope.browser_leaving.as_deref())
        .filter(|key| saved && valid(key));
    let (Some(key), Some(harness)) = (key, approval.harness.as_deref()) else {
        return Value::Null;
    };
    json!({
        "harness": harness,
        "scope": "artifact",
        "action": "allow",
        "artifact_id": key,
        "artifact_hash": Value::Null,
        "workspace": Value::Null,
        "publisher": Value::Null,
    })
}

#[cfg(test)]
#[path = "browser_leak_key_tests.rs"]
mod tests;

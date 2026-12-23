//! Reconstruct a suspended response from the original continuation binding.
use super::{offer_hash, KindResult, ERR_INVALID};
use serde_json::{json, Value};

pub(super) fn frozen_offer(offer: &Value, deadline: &Value) -> Value {
    json!({
        "correlation_id": offer["correlation_id"],
        "harness": offer["harness"],
        "contract_version": offer["contract_version"],
        "capability": "suspended-response",
        "original_hook_attached": true,
        "wait_deadline": deadline,
        "opaque_target_id": null,
    })
}

/// Older residents sent only the selected deadline. Bind the reconstructed
/// offer to that same read without fetching a potentially newer resume row.
pub(crate) fn legacy_frozen_offer(args: &Value) -> KindResult {
    let deadline = &args["frozen_deadline"];
    let offer = frozen_offer(&args["offer"], deadline);
    if !deadline.is_string() || args["offer_hash"] != offer_hash(&offer, false)? {
        return Err(ERR_INVALID);
    }
    Ok(offer)
}

// An approval can be queued before a live hook attaches. Its retry-only
// snapshot has no deadline, so keep the terminal binding in local evidence.
// The public projection and the outbox payload retain their wire formats.
pub(crate) fn finalize_for_store(args: &Value) -> KindResult {
    let mut projection = super::finalize(args)?;
    let offer = &args["offer"];
    if offer["harness"] == "codex"
        && offer["capability"] == "suspended-response"
        && live_terminal(&args["action"], &args["result"]["status"])
    {
        projection["finalization"]["resume_update"]["continuation_evidence"][0]["waitDeadline"] =
            offer["wait_deadline"].clone();
    }
    Ok(projection)
}

fn live_terminal(action: &Value, status: &Value) -> bool {
    matches!(
        (action.as_str(), status.as_str()),
        (Some("allow_once"), Some("resumed")) | (Some("block"), Some("blocked_not_resumed"))
    )
}

// Only reconstruct a candidate for replay. The caller still verifies the
// full original offer hash (including harness and correlation) and action.
pub(super) fn replay_snapshot(source: &Value, prior: &Value, action: &Value) -> Option<Value> {
    let raw: Value = serde_json::from_str(source.as_str()?).ok()?;
    let value = match raw {
        Value::String(text) => serde_json::from_str(&text).ok()?,
        value => value,
    };
    let mut validated = super::snapshot(&value);
    if validated["capability"] == "retry-only" {
        let evidence = &prior["continuation_evidence"][0];
        if prior["harness"] != "codex"
            || evidence["correlationId"] != validated["correlationId"]
            || evidence["status"] != prior["continuation_status"]
            || !live_terminal(action, &evidence["status"])
        {
            return None;
        }
        validated["capability"] = json!("suspended-response");
        validated["hookAttached"] = json!(true);
        validated["waitDeadline"] = evidence["waitDeadline"].clone();
    }
    let deadline = validated["waitDeadline"].as_str()?;
    validated["waitDeadline"] =
        crate::codex_hook_manifest_iso_time::canonical_aware_iso_datetime(deadline)?.into();
    Some(validated)
}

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

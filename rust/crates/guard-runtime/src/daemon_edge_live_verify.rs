//! Verify the exact continuation bytes before the library touches daemon state.
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::path::Path;

pub(crate) const FEATURE: &str = "codex-live-verify-v1";
pub(crate) const COMMAND: &str = "codex-live-verify";
pub(super) const DOMAIN: &[u8] = b"hol-guard:codex-live-prepared:v1\0";

pub(crate) fn verify(input: &[u8]) -> Option<Value> {
    let envelope = crate::strict_json_value(input).ok()?;
    verified_message(&envelope)
}

pub(super) fn verified_message(envelope: &Value) -> Option<Value> {
    let home = Path::new(envelope["guard_home"].as_str()?);
    let message = envelope["message"].as_str()?;
    let signature = envelope["signature"].as_str()?;
    if signature.len() != 64 || signature.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let token = crate::daemon_policy_authority::load_guard_daemon_auth_token(home)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).ok()?;
    mac.update(DOMAIN);
    mac.update(message.as_bytes());
    mac.verify_slice(&hex::decode(signature).ok()?).ok()?;
    // Allow the signed projection and its wrapper, keeping the request item cap.
    let mut decoded = crate::strict_json::parse_with_limits(
        message.as_bytes(),
        crate::strict_json::MAX_JSON_COLLECTION_ITEMS,
        128,
    )
    .ok()?;
    decoded.as_object()?;
    let review = &decoded["projected_review"];
    if review.is_object() {
        let request = &review["claimed_approval_request_id"];
        let claim = &review["claimed_saved_allow_hash"];
        if !(review["workspace"].is_null() || review["workspace"].is_string())
            || (!request.is_null() && request != &decoded["request_id"])
            || (!claim.is_null() && (claim.as_str()?.is_empty() || request.as_str()?.is_empty()))
        {
            return None;
        }
    }
    if decoded.get("projected_review").is_some() {
        let step =
            super::live_worker_step(review.is_object(), decoded.get("fresh_review").is_some());
        if decoded
            .get("worker_step")
            .is_some_and(|value| value != step)
        {
            return None;
        }
        decoded["worker_step"] = json!(step);
    } else if decoded.get("worker_step").is_some() {
        return None;
    }
    if decoded["store_effects"] == true || decoded["probe"] != true {
        let generation = &decoded["outbox_generation"];
        let failure = &decoded["failure"];
        if (!generation.is_null() && generation.as_u64().is_none())
            || (!failure.is_null()
                && !matches!(
                    failure.as_str()?,
                    "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
                ))
        {
            return None;
        }
        if decoded["store_effects"] != true {
            prepare(&mut decoded)?;
        }
    }
    Some(decoded)
}

fn prepare(decoded: &mut Value) -> Option<()> {
    let payload = &decoded["payload"];
    payload.as_object()?;
    let original = &decoded["original"];
    original.as_object()?;
    let prepared = decoded.get("prepared")?;
    if decoded["request_id"].as_str()?.is_empty()
        || !decoded["now"].is_string()
        || original["home_dir"].as_str()? != decoded["home_dir"].as_str()?
        || (!prepared.is_null() && !prepared["authority_resolved"].is_boolean())
    {
        return None;
    }
    let budget = if let Some(projected) = payload.get("projected_hook_payload") {
        let supplied = payload["review_budget_ms"].as_u64()?;
        if decoded["review_only"] != true
            || !decoded["projected_review"].is_object()
            || !projected.is_array()
            || payload["event_name"] != super::FRESH_REVIEW_EVENT
            || payload["worker_route"] != crate::hook_worker_route::DEFAULT
            || !(1..=super::FRESH_REVIEW_BUDGET_MS).contains(&supplied)
        {
            return None;
        }
        supplied
    } else {
        let input = json!(payload["hook_input"].as_str()?);
        decoded["original"]["hook_input"] = input;
        super::FRESH_REVIEW_BUDGET_MS
    };
    decoded["verified_budget_ms"] = json!(budget);
    Some(())
}

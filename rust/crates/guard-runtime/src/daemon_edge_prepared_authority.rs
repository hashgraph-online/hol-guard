//! Authenticate and validate the continuation before the resident touches the store.

use std::path::Path;

use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use super::{FRESH_REVIEW_BUDGET_MS, FRESH_REVIEW_EVENT};
use crate::daemon_policy_authority::load_guard_daemon_auth_token;

pub(crate) const FEATURE: &str = "codex-live-prepared-open-v2";
pub(super) const DOMAIN: &[u8] = b"hol-guard:codex-live-prepared:v1\0";

pub(crate) fn open(home: &str, args: &Map<String, Value>) -> Option<Value> {
    let message = args.get("message")?.as_str()?;
    let signature = args.get("signature")?.as_str()?;
    if signature.len() != 64 || signature.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let signature = hex::decode(signature).ok()?;
    let daemon_auth = load_guard_daemon_auth_token(Path::new(home))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(daemon_auth.as_bytes()).ok()?;
    mac.update(DOMAIN);
    mac.update(message.as_bytes());
    mac.verify_slice(&signature).ok()?;

    let mut decoded: Value = serde_json::from_str(message).ok()?;
    let fields = decoded.as_object()?;
    if decoded["store_effects"] == true {
        validate_effects(&decoded)?;
        return Some(json!({"route": "notify", "args": decoded}));
    }
    let home_dir = decoded["home_dir"].as_str()?;
    if decoded["probe"] == true {
        return Some(json!({"route": "probe", "args": decoded}));
    }
    let prepared = fields.get("prepared")?;
    if decoded["request_id"].as_str()?.is_empty()
        || !decoded["now"].is_string()
        || decoded["original"]["home_dir"] != home_dir
        || (!prepared.is_null() && !prepared["authority_resolved"].is_boolean())
    {
        return None;
    }
    validate_effects(&decoded)?;
    let payload = decoded["payload"].as_object()?;
    // A malformed projection must never fall through to raw input parsing.
    let projected_input = payload.contains_key("projected_hook_payload");
    if let Some(projected) = payload.get("projected_hook_payload") {
        let budget = payload.get("review_budget_ms")?.as_u64()?;
        if !projected.is_array()
            || decoded["review_only"] != true
            || !decoded["projected_review"].is_object()
            || decoded["payload"]["event_name"] != FRESH_REVIEW_EVENT
            || decoded["payload"]["worker_route"] != crate::hook_worker_route::DEFAULT
            || !(1..=FRESH_REVIEW_BUDGET_MS).contains(&budget)
        {
            return None;
        }
    } else {
        decoded["original"]["hook_input"] =
            Value::String(payload.get("hook_input")?.as_str()?.to_owned());
    }
    // Never forward a caller-supplied plan, even on the legacy route.
    decoded["review_step"] = review_step(&decoded, projected_input)?;
    Some(json!({"route": "review", "args": decoded}))
}

fn review_step(message: &Value, projected_input: bool) -> Option<Value> {
    let Some(review) = message.get("projected_review") else {
        return Some(json!({"action": "precheck"}));
    };
    if review.is_null() {
        return Some(json!({"action": "skip"}));
    }
    let workspace = review.get("workspace")?;
    let claim = review.get("claimed_saved_allow_hash")?;
    let id = review.get("claimed_approval_request_id")?;
    if !(workspace.is_null() || workspace.is_string())
        || !(id.is_null() || id == &message["request_id"])
        || !(claim.is_null() || (claim.as_str().is_some_and(|s| !s.is_empty()) && !id.is_null()))
    {
        return None;
    }
    let payload = &message["payload"];
    let Some(wire) = crate::hook_adapter_op::codex_live_input::review_wire(payload) else {
        return Some(json!({"action": "skip"}));
    };
    // A signed verdict is for settlement or admission only. Never run a
    // second review when the first worker refused or returned no answer.
    let action = if message.get("fresh_review").is_some() {
        "settle"
    } else {
        "review"
    };
    Some(json!({
        "action": action,
        "hook_payload": wire,
        "workspace": workspace,
        "claimed_saved_allow_hash": claim,
        "claimed_approval_request_id": id,
        "event_name": projected_input.then_some(FRESH_REVIEW_EVENT),
        "worker_route": projected_input.then_some(crate::hook_worker_route::DEFAULT),
        "review_budget_ms": if projected_input { payload["review_budget_ms"].as_u64()? } else { FRESH_REVIEW_BUDGET_MS },
        "workspace_policy_observed": projected_input && payload["workspace_policy_observed"] == true,
        "store_permissions_repaired": projected_input && payload["store_permissions_repaired"] == true,
    }))
}

fn validate_effects(decoded: &Value) -> Option<()> {
    let generation = &decoded["outbox_generation"];
    let failure = &decoded["failure"];
    if (!generation.is_null() && !generation.is_u64())
        || !(failure.is_null()
            || failure == "native_guard_store_sqlite_corrupt"
            || failure == "native_guard_store_sqlite_io")
    {
        return None;
    }
    Some(())
}

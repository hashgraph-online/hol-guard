//! Authenticate and validate the continuation before the resident touches the store.

use std::path::Path;

use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use super::{FRESH_REVIEW_BUDGET_MS, FRESH_REVIEW_EVENT};
use crate::daemon_policy_authority::load_guard_daemon_auth_token;

pub(crate) const FEATURE: &str = "codex-live-prepared-open-v1";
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
        return Some(json!({"route": "projected", "args": decoded}));
    }
    decoded["original"]["hook_input"] =
        Value::String(payload.get("hook_input")?.as_str()?.to_owned());
    Some(json!({"route": "raw", "args": decoded}))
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

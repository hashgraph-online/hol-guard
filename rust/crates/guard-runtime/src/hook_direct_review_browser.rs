//! BP-T163: the browser intent a reviewed hook browser call files with its
//! approval row, as the relay files it (`mcp_relay_decide_ask_row.rs`), so
//! the card shows the browser review and the queue groups it with the same
//! call made through the relay.
//!
//! Only a row bound to its exact-action token files the intent: the token
//! keeps the saved decision bound to the exact call, while a row without one
//! would let the intent pick the browser match key of a relay approval.

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::mcp_decision::build_mcp_server_identity;
use guard_command::mcp_tool_risk::evaluate_tool_risk;
use serde_json::{Map, Value};
use std::path::Path;

/// The launch-command stand-in a hook-routed server's identity is built from.
const HOOK_SERVER_PREFIX: &str = "hook-mcp:";
/// The risk that keeps a call to a browser that may be the user's own to `session-site` grants.
const SHARED_PROFILE_RISK: &str = "browser_shared_profile";
/// Domain prefix of a hook call's session reference digest.
const HOOK_SESSION_DOMAIN: &str = "hol-guard.browser-hook-session-ref.v1:";

/// The normalized intent, with its risk categories, for a browser MCP call;
/// `None` for any other call or one the normalizer does not recognize.
///
/// BP-T065: the intent is scoped as the relay scopes it (`scope_intent`), with
/// the driver's identity under `guard_home` and the call's target origin, so
/// the card's site grant can bind a hook-routed review to its driver and site.
///
/// A hook names no launch command, so Guard cannot tell whether the server
/// drives a fresh browser or attaches to the user's own. Unless the intent
/// names its profile, the call carries the shared-profile risk, so only a
/// `session-site` grant may cover it, bound to the harness session.
pub(crate) fn browser_intent(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
) -> Option<Value> {
    let call = hook_browser_mcp_call(harness, &Value::Object(payload.clone()))?;
    let categories = evaluate_tool_risk(&call.artifact, &call.arguments).ok()?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let mut intent = crate::mcp_proxy_projection::browser_intent(call.artifact, arguments)?;
    with_hook_server_identity(&mut intent, harness);
    let hash = crate::browser_grant_scope::driver_identity_hash(Path::new(guard_home), &intent);
    let mut intent = crate::browser_grant_scope::scoped_intent(
        &intent,
        hash.as_deref(),
        arguments,
        harness,
        None,
    );
    let mut categories = categories;
    if let Value::Object(fields) = &mut intent {
        let unknown_profile = !matches!(
            fields.get("profile_mode").and_then(Value::as_str),
            Some("isolated" | "dedicated")
        );
        if unknown_profile && !categories.iter().any(|risk| risk == SHARED_PROFILE_RISK) {
            categories.push(SHARED_PROFILE_RISK.to_owned());
        }
        match session_ref_digest(harness, payload) {
            Some(digest) => fields.insert("session_ref_digest".to_owned(), Value::String(digest)),
            None => fields.remove("session_ref_digest"),
        };
        fields.insert(
            "risk_categories".to_owned(),
            Value::Array(categories.into_iter().map(Value::String).collect()),
        );
    }
    Some(intent)
}

/// The digest of the harness session a hook call runs in, which a `session-site` grant names.
/// `None` when the payload names no session.
fn session_ref_digest(harness: &str, payload: &Map<String, Value>) -> Option<String> {
    let session = crate::mcp_tool_policy_provider::hook::session_id_of(harness, payload)?;
    let session = session.trim();
    if session.is_empty() {
        return None;
    }
    let named = format!("{HOOK_SESSION_DOMAIN}{harness}:{session}");
    Some(guard_policy_snapshot::digest_bytes(named.as_bytes()))
}

/// The hook names no launch command, so a hook-routed server has no config identity. It is named
/// by the harness and the server name the harness gives it, as an observed connector is, so a
/// site grant filed from a hook review binds to that harness's server of that name. A server the
/// call already names an identity for keeps it.
fn with_hook_server_identity(intent: &mut Value, harness: &str) {
    let Some(fields) = intent.as_object_mut() else {
        return;
    };
    if fields
        .get("mcp_server_identity_hash")
        .and_then(Value::as_str)
        .is_some_and(|hash| !hash.trim().is_empty())
    {
        return;
    }
    let Some(server) = fields
        .get("mcp_server_name")
        .and_then(Value::as_str)
        .filter(|server| !server.trim().is_empty())
    else {
        return;
    };
    let command = format!("{HOOK_SERVER_PREFIX}{harness}:{server}");
    let identity = build_mcp_server_identity("", &command, &[], "hook", None, &[]);
    fields.insert(
        "mcp_server_identity_hash".to_owned(),
        Value::String(identity.identity_hash),
    );
}

/// The row's `risk_signals`: for a provider-caused review, the provider signals the hook's
/// floor held for this call, so the row names the provider as a relayed row does and allowing it
/// counts as an allow-through of that provider's reason. Empty for every other review.
pub(crate) fn review_signals(
    harness: &str,
    payload: &Map<String, Value>,
    result: &Map<String, Value>,
) -> Vec<String> {
    use crate::mcp_tool_policy_provider::{hook, PROVIDER_REVIEW_SOURCE};
    if result.get("reason_code").and_then(Value::as_str) != Some(PROVIDER_REVIEW_SOURCE) {
        return Vec::new();
    }
    hook::held_signals(
        hook::session_id_of(harness, payload).as_deref(),
        hook::call_id_of(payload).as_deref(),
    )
}

#[cfg(test)]
#[path = "hook_direct_review_browser_tests.rs"]
mod tests;

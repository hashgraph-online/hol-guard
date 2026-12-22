//! Browser intent projection, exact-match context and temporary-grant
//! selectors for routine browser MCP calls.

use guard_command::browser_mcp_intent::evaluate_browser_mcp;
use guard_command::mcp_tool_signals::browser_arguments;
use guard_contracts::{
    ApprovalResolutionPlanBrowserIntentV1, BrowserAutomationIntentV1, BrowserMcpArtifactV1,
    BrowserMcpRequestV1, BrowserMcpResultV1, McpToolArgumentsV1, McpToolPolicySubjectV1,
};
use serde_json::{json, Value};

use crate::context_digest::python_strip;

const SELECTOR_PREFIX: &str = "mcp-temporary-grant:v1";
pub(crate) const INFORMATIONAL_CATEGORY: &str = "browser_external_domain";

pub(crate) fn browser_intent(
    subject: &McpToolPolicySubjectV1,
) -> Result<Option<BrowserAutomationIntentV1>, &'static str> {
    normalized_browser_intent(&subject.artifact, &subject.arguments)
}

/// The normalized browser intent the grant path reads for one call of `artifact`.
pub(crate) fn normalized_browser_intent(
    artifact: &BrowserMcpArtifactV1,
    arguments: &McpToolArgumentsV1,
) -> Result<Option<BrowserAutomationIntentV1>, &'static str> {
    let result = evaluate_browser_mcp(&BrowserMcpRequestV1::Normalize {
        artifact: artifact.clone(),
        arguments: browser_arguments(arguments),
    })?;
    match result {
        BrowserMcpResultV1::Normalize { intent } => Ok(intent.map(|boxed| *boxed)),
        _ => Err("native_mcp_tool_policy_decide_browser_invalid"),
    }
}

fn enum_text<T: serde::Serialize>(value: &T) -> Option<String> {
    match serde_json::to_value(value).ok()? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

/// The exact-match context `intent` is looked up under. A call with no URL of
/// its own takes the origin of the page the relayed session is on, as its
/// review row files it (`browser_grant_scope::scoped_intent`, BP-T062), so the
/// allow saved from that row answers it on that site only.
pub(crate) fn lookup_context(
    intent: Option<&BrowserAutomationIntentV1>,
    arguments: &McpToolArgumentsV1,
    page_url: Option<&str>,
) -> Option<String> {
    let mut scoped = intent?.clone();
    let origin = serde_json::to_value(&scoped).ok().and_then(|fields| {
        let arguments = crate::browser_grant_scope::arguments_map(arguments);
        crate::browser_page_scope::page_origin(fields.as_object()?, &arguments, page_url)
    });
    if origin.is_some() {
        scoped.target_origin = origin;
    }
    exact_match_context(Some(&scoped))
}

fn text(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| !value.is_empty())
}

/// The exact-match context a saved browser approval is stored under.
pub(crate) fn exact_match_context(intent: Option<&BrowserAutomationIntentV1>) -> Option<String> {
    let intent = intent?;
    let kind = enum_text(&intent.intent).unwrap_or_default();
    if kind.is_empty() && intent.operation.is_empty() && intent.target_origin.is_none() {
        return None;
    }
    let mut flags: Vec<String> = intent
        .sensitive_surface_flags
        .iter()
        .filter_map(enum_text)
        .filter(|flag| !flag.is_empty())
        .collect();
    flags.sort();
    let mut payload = json!({
        "intent": kind,
        "operation": intent.operation,
        "target_origin": intent.target_origin,
        "target_path_prefix": intent.target_path_prefix,
        "profile_mode": enum_text(&intent.profile_mode),
        "server_identity_hash": intent.mcp_server_identity_hash,
        "tool_identity_hash": intent.mcp_tool_identity_hash,
        "schema_hash": intent.mcp_schema_hash,
        "sensitive_surface_flags": flags,
    });
    // BPN-T043: an Always allow on a high-stakes step is bound to that step kind. The key is
    // left out when there is no step, so earlier saved approvals keep matching.
    if let Some(step) = intent.step_kind.as_ref().and_then(enum_text) {
        payload["step_kind"] = Value::String(step);
    }
    // BPN-T075: an Always allow on a typed secret is bound to that kind of secret, the same way.
    if let Some(secret) = intent.secret_kind.as_ref().and_then(enum_text) {
        payload["secret_kind"] = Value::String(secret);
    }
    let mut bytes = Vec::new();
    crate::context_digest_json::write_canonical_json_with_limit(&payload, &mut bytes, usize::MAX)
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// `browser_mcp_exact_match_context`. An origin the relay took from the page
/// is bound like any other: the lookup reads the same page origin, so the
/// saved allow answers that call on that site only.
pub(crate) fn saved_browser_context(
    intent: &ApprovalResolutionPlanBrowserIntentV1,
) -> Option<String> {
    let origin = text(&intent.target_origin);
    if text(&intent.intent).is_none() && text(&intent.operation).is_none() && origin.is_none() {
        return None;
    }
    let mut flags: Vec<&str> = intent
        .sensitive_surface_flags
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|flag| !flag.is_empty())
        .collect();
    flags.sort_unstable();
    let mut context = json!({
        "intent": text(&intent.intent),
        "operation": text(&intent.operation),
        "target_origin": origin,
        "target_path_prefix": text(&intent.target_path_prefix),
        "profile_mode": text(&intent.profile_mode),
        "server_identity_hash": text(&intent.mcp_server_identity_hash),
        "tool_identity_hash": text(&intent.mcp_tool_identity_hash),
        "schema_hash": text(&intent.mcp_schema_hash),
        "sensitive_surface_flags": flags,
    });
    // BPN-T043: bound like the lookup binds it, only when there is a step.
    if let Some(step) = text(&intent.step_kind) {
        context["step_kind"] = json!(step);
    }
    // BPN-T075: so is a typed secret.
    if let Some(secret) = text(&intent.secret_kind) {
        context["secret_kind"] = json!(secret);
    }
    crate::guard_store_json::dumps_sorted(&context)
}

/// The routine grant category of a normalized browser intent, if it has one.
pub(crate) fn grant_category(intent: &BrowserAutomationIntentV1) -> Option<&'static str> {
    enum_text(&intent.intent).as_deref().and_then(category_for)
}

pub(crate) fn category_for(intent: &str) -> Option<&'static str> {
    match intent {
        "browser.navigation" => Some("browser_navigation"),
        "browser.inspect" => Some("browser_inspection"),
        "browser.interact" => Some("browser_interaction"),
        _ => None,
    }
}

/// The grant rule every reader shares: the routine category is claimed, and
/// nothing beyond it but the informational external-domain flag.
pub(crate) fn risks_allow_grant<S: AsRef<str>>(category: &str, risks: &[S]) -> bool {
    risks.iter().any(|risk| risk.as_ref() == category)
        && risks.iter().all(|risk| {
            let risk = risk.as_ref();
            risk == category || risk == INFORMATIONAL_CATEGORY
        })
}

/// Grant selectors, most specific first, for a routine browser capability.
/// Anything that adds risk beyond the routine category yields none.
pub(crate) fn grant_selectors(
    intent: Option<&BrowserAutomationIntentV1>,
    risk_categories: &[String],
    artifact_id: &str,
    artifact_hash: &str,
) -> Vec<String> {
    let Some(intent) = intent else {
        return Vec::new();
    };
    let identity = intent
        .mcp_server_identity_hash
        .as_deref()
        .map(python_strip)
        .filter(|hash| !hash.is_empty());
    let named = python_strip(&intent.mcp_server_name);
    let category = grant_category(intent);
    let (Some(identity), Some(category)) = (identity, category) else {
        return Vec::new();
    };
    if named.is_empty() || !risks_allow_grant(category, risk_categories) {
        return Vec::new();
    }
    vec![
        exact_grant_selector(artifact_id, artifact_hash),
        scope_grant_selector(identity, Some(category)),
        scope_grant_selector(identity, None),
    ]
}

/// `temporary_mcp_exact_grant_selector`: one exact call of one artifact.
pub(crate) fn exact_grant_selector(artifact_id: &str, artifact_hash: &str) -> String {
    let digest =
        guard_policy_snapshot::digest_bytes(format!("{artifact_id}\0{artifact_hash}").as_bytes());
    format!("{SELECTOR_PREFIX}:exact:{digest}")
}

/// `temporary_mcp_grant_selector`: one category of a server, or the whole
/// server when no category is named.
pub(crate) fn scope_grant_selector(server_identity_hash: &str, category: Option<&str>) -> String {
    match category {
        Some(category) => format!("{SELECTOR_PREFIX}:{server_identity_hash}:category:{category}"),
        None => format!("{SELECTOR_PREFIX}:{server_identity_hash}:server"),
    }
}

#[cfg(test)]
#[path = "mcp_tool_policy_grants_tests.rs"]
mod tests;

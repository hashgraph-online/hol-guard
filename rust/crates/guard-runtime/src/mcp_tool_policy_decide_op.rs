//! `McpToolPolicyDecide` - resident op owning the non-package MCP tool-call
//! policy composition: current floors, provider/account review, temporary
//! choices, saved reuse, claim disposition and fresh post-claim authority.
//!
//! The op is pure and observation driven (see `guard_contracts`): it names the
//! next effect Python must run, and decides once every result is observed.
//! Python never recomputes a verdict; an `error` result or an unreachable
//! resident must be treated as a fail-closed block by the caller.

use guard_contracts::{
    McpToolPolicyDecideRequestV1, McpToolPolicyDecideResultV1, McpToolPolicyObservationV1,
    McpToolPolicySubjectV1, MCP_TOOL_POLICY_DECIDE_MAX_BYTES,
    MCP_TOOL_POLICY_DECIDE_MAX_OBSERVATIONS, MCP_TOOL_POLICY_DECIDE_REQUEST_SCHEMA,
    MCP_TOOL_POLICY_DECIDE_RESULT_SCHEMA,
};
use serde_json::Value;
use std::path::Path;

use crate::browser_grant_scope;

use crate::mcp_tool_policy_decision::Decision;
use crate::mcp_tool_policy_flow::{evaluate_pass, Ctx, Flow, Pass, Phase, Stop};
use crate::mcp_tool_policy_provider::open_provider_store;
use crate::mcp_tool_policy_revalidate::revalidate;

const ERR_INVALID: &str = "native_mcp_tool_policy_decide_request_invalid";
const ERR_SCHEMA: &str = "native_mcp_tool_policy_decide_schema_mismatch";
const ERR_TOO_LARGE: &str = "native_mcp_tool_policy_decide_request_too_large";

fn request_digest(request: &McpToolPolicyDecideRequestV1) -> Result<String, &'static str> {
    let material = serde_json::to_value(request).map_err(|_| ERR_INVALID)?;
    let mut bytes = Vec::with_capacity(2048);
    crate::context_digest_json::write_canonical_json_with_limit(&material, &mut bytes, usize::MAX)
        .map_err(|_| ERR_INVALID)?;
    if bytes.len() > MCP_TOOL_POLICY_DECIDE_MAX_BYTES {
        return Err(ERR_TOO_LARGE);
    }
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

/// The most `browser_driver_scope` needs one decision answers in-process:
/// the relay's and the hook's identity per phase, with room for a refreshed
/// subject.
const MAX_SCOPE_ANSWERS: usize = 8;

/// Runs the flow, answering the resident's own `browser_driver_scope` needs
/// in-process (BP-T065). Every other need goes back to the caller unchanged.
/// A caller's own answer to a scope need is dropped, so the driver identity a
/// grant is looked up under is always the resident's.
fn decide(
    request: &McpToolPolicyDecideRequestV1,
    catalog: Option<&crate::contributed_mcp_decision_op::Catalog<'_>>,
    guard_home: Option<&Path>,
) -> Flow<Decision> {
    let mut observations: Vec<McpToolPolicyObservationV1> = request
        .observations
        .iter()
        .filter(|observation| !is_scope_need(&observation.need))
        .cloned()
        .collect();
    for _ in 0..MAX_SCOPE_ANSWERS {
        match decide_pass(request, &observations, catalog) {
            Err(Stop::Need(need)) => {
                let answered = browser_grant_scope::answer(None, guard_home, &need)
                    .or_else(|| crate::browser_agent_site_grants::answer(None, guard_home, &need))
                    .or_else(|| crate::relay_session_handoff::answer(guard_home, &need))
                    .or_else(|| crate::relay_approved_call::answer(guard_home, &need));
                let Some(result) = answered else {
                    return Err(Stop::Need(need));
                };
                observations.push(McpToolPolicyObservationV1 { need, result });
            }
            done => return done,
        }
    }
    decide_pass(request, &observations, catalog)
}

fn is_scope_need(need: &Value) -> bool {
    need.get("kind").and_then(Value::as_str) == Some(browser_grant_scope::NEED_KIND)
        || crate::browser_agent_site_grants::is_need(need)
        || crate::relay_session_handoff::is_need(need)
        || crate::relay_approved_call::is_need(need)
}

fn decide_pass(
    request: &McpToolPolicyDecideRequestV1,
    observations: &[McpToolPolicyObservationV1],
    catalog: Option<&crate::contributed_mcp_decision_op::Catalog<'_>>,
) -> Flow<Decision> {
    if request.schema != MCP_TOOL_POLICY_DECIDE_REQUEST_SCHEMA {
        return Err(Stop::Fail(ERR_SCHEMA));
    }
    if request.observations.len() > MCP_TOOL_POLICY_DECIDE_MAX_OBSERVATIONS {
        return Err(Stop::Fail(ERR_TOO_LARGE));
    }
    let provider_store = open_provider_store(request.lookup.as_ref());
    let ctx = Ctx {
        observations,
        lookup: request.lookup.as_ref(),
        memo: None,
        catalog,
        provider_store: provider_store.as_deref(),
        page_url: None,
        page_script_hashes: &[],
    };
    match evaluate_pass(
        &ctx,
        &request.subject,
        Phase::Initial,
        request.claim_saved_approval,
    )? {
        Pass::Final(decision) => Ok(*decision),
        Pass::Claimed { row, disposition } => revalidate(&ctx, &request.subject, &row, disposition),
    }
}

fn result(
    request: &McpToolPolicyDecideRequestV1,
    request_sha256: String,
    status: &str,
    code: &str,
    payload: Option<Value>,
) -> Result<Vec<u8>, String> {
    crate::resident_protocol::encode_response(&McpToolPolicyDecideResultV1 {
        schema: MCP_TOOL_POLICY_DECIDE_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status: status.to_owned(),
        code: code.to_owned(),
        payload,
    })
}

#[cfg(test)]
pub(crate) fn evaluate_mcp_tool_policy_decide_request(
    request: &McpToolPolicyDecideRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_with_catalog(request, None, None)
}

pub(crate) fn evaluate_with_store(
    request: &McpToolPolicyDecideRequestV1,
    store: Option<&crate::policy_store::PolicySnapshotStore>,
) -> Result<Vec<u8>, String> {
    if let Some(extension) = &request.subject.extension {
        crate::contributed_mcp_decision_op::with_catalog(store, &extension.guard_home, |catalog| {
            evaluate_with_catalog(
                request,
                Some(catalog),
                Some(Path::new(&extension.guard_home)),
            )
        })
    } else {
        // A refreshed subject may introduce extension evidence after an
        // approval claim. Capture authority even when the initial subject
        // carries none, so revalidation cannot fall back to the core catalog.
        let store = store.ok_or("native_contributed_mcp_authority_unavailable")?;
        let guard_home = crate::resident_state::private_root_for_state_base(store.state_base())?;
        crate::contributed_mcp_decision_op::with_catalog(
            Some(store),
            &guard_home.to_string_lossy(),
            |catalog| evaluate_with_catalog(request, Some(catalog), Some(&guard_home)),
        )
    }
}

fn evaluate_with_catalog(
    request: &McpToolPolicyDecideRequestV1,
    catalog: Option<&crate::contributed_mcp_decision_op::Catalog<'_>>,
    guard_home: Option<&Path>,
) -> Result<Vec<u8>, String> {
    // The resident is started without a Guard home, and the ports of Guard's
    // own approval center are the call's home's.
    let _guard_home = guard_command::browser_guard_origin::scope_call_guard_home(
        guard_home.and_then(Path::to_str),
    );
    // Digest failures are this op's own typed error result, not a transport
    // error (which the resident would redact to invalid-json).
    let digest = match request_digest(request) {
        Ok(digest) => digest,
        Err(code) => return result(request, String::new(), "error", code, None),
    };
    match decide(request, catalog, guard_home) {
        Ok(decision) => {
            let mut payload = decision.to_value();
            let connector = crate::mcp_tool_policy_connector::connector_setup_with_catalog(
                &request.subject,
                &decision,
                catalog,
            );
            if let (Some(connector), Some(object)) = (connector, payload.as_object_mut()) {
                // Present only for a non-recognition review; every other
                // payload is byte-for-byte what it was.
                object.insert("connector_setup".to_owned(), connector);
            }
            if let (Some(class), Some(object)) = (
                crate::mcp_tool_policy_effect::effect_class(&classified_subject(request)),
                payload.as_object_mut(),
            ) {
                // Present only for a server reached over HTTP; the action is unchanged.
                object.insert("effect_class".to_owned(), Value::from(class));
            }
            if let (Some(input), Some(object)) = (&request.proxy, payload.as_object_mut()) {
                object.insert(
                    "proxy".to_owned(),
                    // The proxy answers `_allow_after_native_prompt` itself, so
                    // the route names the fact and the caller supplies it.
                    crate::mcp_tool_policy_proxy::proxy_payload(input, &decision, |_| None),
                );
            }
            result(request, digest, "ok", "ok", Some(payload))
        }
        Err(Stop::Need(need)) => result(request, digest, "need", "need", Some(need)),
        Err(Stop::Fail(code)) => result(request, digest, "error", code, None),
    }
}

/// The subject the decision judged: a revalidation's refreshed authority
/// when the caller provided one, else the request's own. A failed refresh
/// judged the initial subject (under the reapproval floor), so it names it.
fn classified_subject(request: &McpToolPolicyDecideRequestV1) -> McpToolPolicySubjectV1 {
    request
        .observations
        .iter()
        .find(|observation| {
            observation.need.get("kind").and_then(Value::as_str) == Some("fresh_authority")
        })
        .filter(|observation| {
            observation.result.get("status").and_then(Value::as_str) == Some("provided")
        })
        .and_then(|observation| observation.result.get("subject").cloned())
        .and_then(|subject| serde_json::from_value(subject).ok())
        .unwrap_or_else(|| request.subject.clone())
}

#[cfg(test)]
#[path = "mcp_tool_policy_decide_op_tests.rs"]
mod tests;

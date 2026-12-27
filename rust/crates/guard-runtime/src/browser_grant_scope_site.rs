//! The site selectors a relay call is looked up under, including the grants
//! its harness's hook filed for the same call (`hook_direct_review_browser.rs`).

use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::{
    arguments_map, filed_intent, need, parts, scoped_intent, site_grant_selectors, with_session,
};
use crate::browser_driver_ledger::{driver_identity_hash, driver_key};
use crate::mcp_tool_policy_flow::{Ctx, Flow, Phase, Stop, ERR_OBSERVATION};
use crate::relay_session_handoff as handoff;

/// The site selectors, tried before the legacy ones. The driver identity
/// comes from the resident's ledger through a need; with no identity the
/// list is empty.
///
/// A harness that wraps a server in the relay also runs its hook on the same
/// call, and the hook files grants under a name-only identity
/// (`hook_direct_review_browser.rs`). Those grants are tried after the
/// relay's own, and only while the relay's identity covers the call at the
/// driver's first schema epoch. The hook form carries no schema, so its own
/// epoch never moves: once the relay has seen a schema change, the hook's
/// grants predate it and are no longer tried.
pub(super) fn site_selectors_for(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    risks: &[String],
) -> Flow<Vec<String>> {
    let Some(filed) = intent.and_then(filed_intent) else {
        return Ok(Vec::new());
    };
    let Some((hash, mut selectors)) = selectors_under(ctx, phase, subject, &filed, risks)? else {
        return Ok(Vec::new());
    };
    if !at_first_epoch(phase, &filed, &hash) {
        return Ok(selectors);
    }
    let hooked = crate::hook_direct::saved_decision::review_request::browser::as_hook_filed_from(
        &filed,
        &subject.harness,
        &subject.artifact,
    );
    if let Some(hooked) = hooked {
        let handed = handed_session(ctx, subject, &hooked)?;
        let sessions = std::iter::once(Session::Noise(subject.noise_session.as_deref()))
            .chain(handed.as_deref().map(Session::Handed));
        for session in sessions {
            let hook = selectors_in(ctx, phase, subject, &hooked, risks, session)?;
            for selector in hook.map(|(_, selectors)| selectors).unwrap_or_default() {
                if !selectors.contains(&selector) {
                    selectors.push(selector);
                }
            }
        }
    }
    let saved_elsewhere = agent_site_grants(ctx, subject, &selectors)?;
    selectors.extend(saved_elsewhere);
    crate::browser_own_gate::gates_first(&mut selectors);
    Ok(selectors)
}

/// The grants for the same site the user gave this agent on another route
/// (`browser_agent_site_grants.rs`). Like the hook's, they are tried only while the call's own
/// driver has not changed a tool, so a changed driver is still reviewed.
fn agent_site_grants(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    selectors: &[String],
) -> Flow<Vec<String>> {
    let Some(need) = crate::browser_agent_site_grants::need(&subject.harness, selectors) else {
        return Ok(Vec::new());
    };
    match ctx.ask(need)?.get("selectors").and_then(Value::as_array) {
        Some(found) => Ok(found
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()),
        None => Err(Stop::Fail(ERR_OBSERVATION)),
    }
}

/// The harness session a site selector is scoped to: the relay's own noise
/// session, or the session the hook handed over for this exact call
/// (`relay_session_handoff.rs`).
#[derive(Clone, Copy)]
enum Session<'a> {
    Noise(Option<&'a str>),
    Handed(&'a str),
}

/// The digest of the harness session the hook handed over for this exact call,
/// or `None` when the hook recorded no live handoff for it. Only a relayed call
/// (one with a noise session) asks.
fn handed_session(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    hooked: &Value,
) -> Flow<Option<String>> {
    let Some(relay) = subject.noise_session.as_deref() else {
        return Ok(None);
    };
    let text = |key| hooked.get(key).and_then(Value::as_str);
    let (Some(server), Some(tool)) = (text("mcp_server_identity_hash"), text("mcp_tool_name"))
    else {
        return Ok(None);
    };
    let arguments = arguments_map(&subject.arguments);
    let Some(call) = handoff::call_digest(&subject.harness, server, tool, &arguments) else {
        return Ok(None);
    };
    match ctx
        .ask(handoff::need(&call, relay, server))?
        .get("session_ref_digest")
    {
        Some(Value::String(digest)) if crate::browser_session_schema::is_digest(digest) => {
            Ok(Some(digest.clone()))
        }
        Some(Value::Null) => Ok(None),
        _ => Err(Stop::Fail(ERR_OBSERVATION)),
    }
}

/// Whether the harness's hook allowed this exact call on the user's approval moments ago
/// (`relay_approved_call.rs`). Only a relayed browser call (one with a noise session and a hook
/// identity for its driver) asks, and the resident claims the hook's row for this relay.
pub(crate) fn hook_approved_call(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
) -> Flow<bool> {
    let Some(relay) = subject.noise_session.as_deref() else {
        return Ok(false);
    };
    let Some((server, call)) = hook_call(subject, intent) else {
        return Ok(false);
    };
    match ctx
        .ask(crate::relay_approved_call::need(&call, relay, &server))?
        .get("approved")
    {
        Some(Value::Bool(approved)) => Ok(*approved),
        _ => Err(Stop::Fail(ERR_OBSERVATION)),
    }
}

/// The hook's server identity for a browser call and the digest it records the exact call under.
fn hook_call(
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
) -> Option<(String, String)> {
    let hooked = crate::hook_direct::saved_decision::review_request::browser::as_hook_filed_from(
        &intent.and_then(filed_intent)?,
        &subject.harness,
        &subject.artifact,
    )?;
    let text = |key| hooked.get(key).and_then(Value::as_str);
    let server = text("mcp_server_identity_hash")?;
    let arguments = arguments_map(&subject.arguments);
    let tool = text("mcp_tool_name")?;
    let call = handoff::call_digest(&subject.harness, server, tool, &arguments)?;
    Some((server.to_owned(), call))
}

/// Pairs this relay with the harness session whose hook recorded the browser call it just allowed
/// (`relay_session_handoff::pair_allowed`). Any other call pairs nothing.
pub(crate) fn pair_allowed(guard_home: &std::path::Path, subject: &McpToolPolicySubjectV1) {
    let Some(relay) = subject.noise_session.as_deref() else {
        return;
    };
    let intent = crate::mcp_tool_policy_grants::browser_intent(subject);
    if let Some((server, call)) = hook_call(subject, intent.ok().flatten().as_ref()) {
        handoff::pair_allowed(guard_home, &call, relay, &server);
    }
}

/// Whether `hash` is the identity `filed`'s driver had before any schema
/// change ended its grants.
fn at_first_epoch(phase: Phase, filed: &Value, hash: &str) -> bool {
    let Some(Value::Object(need)) = filed
        .as_object()
        .and_then(|fields| need(phase.as_str(), fields))
    else {
        return false;
    };
    parts(&need)
        .and_then(|(identity, _)| driver_key(&identity).ok())
        .is_some_and(|key| driver_identity_hash(&key, 0) == hash)
}

/// The driver identity hash and site selectors of `filed`, or `None` when its
/// driver has no identity.
fn selectors_under(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    filed: &Value,
    risks: &[String],
) -> Flow<Option<(String, Vec<String>)>> {
    let session = Session::Noise(subject.noise_session.as_deref());
    selectors_in(ctx, phase, subject, filed, risks, session)
}

/// [`selectors_under`] scoped to `session`.
fn selectors_in(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    filed: &Value,
    risks: &[String],
    session: Session<'_>,
) -> Flow<Option<(String, Vec<String>)>> {
    let Some(need) = filed
        .as_object()
        .and_then(|fields| need(phase.as_str(), fields))
    else {
        return Ok(None);
    };
    let answered = ctx.ask(need)?;
    let hash = match answered.get("driver_identity_hash") {
        Some(Value::String(hash)) => hash.clone(),
        Some(Value::Null) => return Ok(None),
        _ => return Err(Stop::Fail(ERR_OBSERVATION)),
    };
    let arguments = arguments_map(&subject.arguments);
    let mut scoped = scoped_intent(
        filed,
        Some(&hash),
        &arguments,
        &subject.harness,
        ctx.page_url,
    );
    crate::browser_site_upload::mark(
        &mut scoped,
        &arguments,
        subject.workspace.as_deref().map(std::path::Path::new),
    );
    match session {
        Session::Noise(noise) => with_session(&mut scoped, noise),
        Session::Handed(digest) => {
            if let Some(fields) = scoped.as_object_mut() {
                fields.insert(
                    "session_ref_digest".to_owned(),
                    Value::String(digest.to_owned()),
                );
            }
        }
    }
    let selectors = site_grant_selectors(&scoped, risks);
    Ok(Some((hash, selectors)))
}

#[cfg(test)]
#[path = "browser_grant_scope_site_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_grant_scope_approved_tests.rs"]
mod approved_tests;

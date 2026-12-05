//! The site selectors a relay call is looked up under, including the grants
//! its harness's hook filed for the same call (`hook_direct_review_browser.rs`).

use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::{
    arguments_map, filed_intent, need, parts, scoped_intent, site_grant_selectors, with_session,
};
use crate::browser_driver_ledger::{driver_identity_hash, driver_key};
use crate::mcp_tool_policy_flow::{Ctx, Flow, Phase, Stop, ERR_OBSERVATION};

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
    let hooked = crate::hook_direct::saved_decision::review_request::browser::as_hook_filed(
        &filed,
        &subject.harness,
    );
    if let Some(hooked) = hooked {
        let hook = selectors_under(ctx, phase, subject, &hooked, risks)?;
        for selector in hook.map(|(_, selectors)| selectors).unwrap_or_default() {
            if !selectors.contains(&selector) {
                selectors.push(selector);
            }
        }
    }
    Ok(selectors)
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
    with_session(&mut scoped, subject.noise_session.as_deref());
    let selectors = site_grant_selectors(&scoped, risks);
    Ok(Some((hash, selectors)))
}

#[cfg(test)]
#[path = "browser_grant_scope_site_tests.rs"]
mod tests;

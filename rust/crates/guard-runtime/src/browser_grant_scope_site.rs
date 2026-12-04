//! The site selectors a relay call is looked up under, including the grants
//! its harness's hook filed for the same call (`hook_direct_review_browser.rs`).

use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::{arguments_map, filed_intent, need, scoped_intent, site_grant_selectors, with_session};
use crate::mcp_tool_policy_flow::{Ctx, Flow, Phase, Stop, ERR_OBSERVATION};

/// The site selectors, tried before the legacy ones. The driver identity
/// comes from the resident's ledger through a need; with no identity the
/// list is empty.
///
/// A harness that wraps a server in the relay also runs its hook on the same
/// call, and the hook files grants under a name-only identity
/// (`hook_direct_review_browser.rs`). Those grants are tried after the
/// relay's own, and only while the relay's identity covers the call, so a
/// changed or unrecorded schema still ends them here.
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
    let Some(mut selectors) = selectors_under(ctx, phase, subject, &filed, risks)? else {
        return Ok(Vec::new());
    };
    let hooked = crate::hook_direct::saved_decision::review_request::browser::as_hook_filed(
        &filed,
        &subject.harness,
    );
    if let Some(hooked) = hooked {
        for selector in selectors_under(ctx, phase, subject, &hooked, risks)?.unwrap_or_default() {
            if !selectors.contains(&selector) {
                selectors.push(selector);
            }
        }
    }
    Ok(selectors)
}

/// The site selectors of `filed`, or `None` when its driver has no identity.
fn selectors_under(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    filed: &Value,
    risks: &[String],
) -> Flow<Option<Vec<String>>> {
    let Some(need) = filed
        .as_object()
        .and_then(|fields| need(phase.as_str(), fields))
    else {
        return Ok(None);
    };
    let answered = ctx.ask(need)?;
    let hash = match answered.get("driver_identity_hash") {
        Some(Value::String(hash)) => hash.as_str(),
        Some(Value::Null) => return Ok(None),
        _ => return Err(Stop::Fail(ERR_OBSERVATION)),
    };
    let arguments = arguments_map(&subject.arguments);
    let mut scoped = scoped_intent(
        filed,
        Some(hash),
        &arguments,
        &subject.harness,
        ctx.page_url,
    );
    with_session(&mut scoped, subject.noise_session.as_deref());
    Ok(Some(site_grant_selectors(&scoped, risks)))
}

#[cfg(test)]
#[path = "browser_grant_scope_site_tests.rs"]
mod tests;

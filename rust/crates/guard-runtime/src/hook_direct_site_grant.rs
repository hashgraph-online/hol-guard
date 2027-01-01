//! BP-T065: a site grant answers a hook-routed browser review as it answers the same call on the
//! relay (`mcp_tool_policy_flow::apply_temporary_grant`).
//!
//! - Only the plain browser MCP review (`native_mcp_tool_review` at `review`) that an approval may
//!   override is answered, or the same review when the shipped unreviewed-MCP-tool setting alone
//!   raised it to a reapproval (`native_browser_reapproval_required`). Any other re-approval, a
//!   block, and a review another layer raised (a provider, the network or debug-port overlays, a
//!   runtime finding) keep asking, as the relay applies the grant before those floors.
//! - The call's intent is the one its review row files ([`browser_intent`]): scoped to the driver
//!   identity and the target origin. A tool the driver profile does not map has no driver hash, so
//!   no site grant covers it.
//! - The site selectors are tried most specific first, through the verified lookup the exact-action
//!   decision is read with. Only an allow the approval gate saved for exactly that selector covers
//!   the call.
//! - A site the user blocked is checked first, as the relay checks it (BP-T064): a block the
//!   approval gate saved for the call's site or site group leaves the review standing, whatever a
//!   grant would allow.

use super::store::StoreShape;
use super::{lookup, render, Context, HookDirectDefer};
use crate::browser_grant_scope::site_grant_selectors;
use crate::browser_site_deny::call_deny_selectors;
use crate::policy_enforcement::BROWSER_REAPPROVAL_REASON;
use guard_command::hook_responses::Object;
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::path::Path;

/// The edge's review of a browser MCP call no other layer has raised.
pub(crate) const BROWSER_REVIEW_CODE: &str = "native_mcp_tool_review";
/// Whether `result`'s code and action are the browser review a site grant may answer: that review,
/// or the same one the shipped unreviewed-MCP-tool setting alone raised to a reapproval.
fn browser_review(result: &Object) -> bool {
    let text = |key| result.get(key).and_then(Value::as_str);
    match text("reason_code") {
        Some(BROWSER_REVIEW_CODE) => text("minimum_action") == Some("review"),
        Some(BROWSER_REAPPROVAL_REASON) => text("minimum_action") == Some("require-reapproval"),
        _ => false,
    }
}
const GRANT_REASON_CODE: &str = "temporary-mcp-grant";
const GRANT_REASON: &str = "A site approval you gave covers this routine browser action.";

/// The selectors a site grant answers a call under: the grant selectors, most specific first,
/// and the deny selectors of the call's site, checked before any of them. It reads as the grant
/// selectors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SiteSelectors {
    pub(crate) deny: Vec<String>,
    pub(crate) grant: Vec<String>,
    /// The call names no page, and Guard's own relay decides it with the page it confirms
    /// ([`relay::relay_decides`]).
    pub(crate) relay: bool,
    /// A settings list names the call's site, so it needs no grant (`browser_team_policy.rs`).
    pub(crate) listed: bool,
    /// The page a navigation opens, remembered once a site grant allows it ([`page`]).
    pub(crate) page: Option<page::Page>,
    /// The harness session handed to Guard's relay once a site grant allows the call
    /// ([`relay::handoff`]).
    pub(crate) handoff: Option<crate::relay_session_handoff::Handoff>,
}

impl SiteSelectors {
    /// Whether no site rule has a say in the call.
    pub(crate) fn is_empty(&self) -> bool {
        self.deny.is_empty()
            && self.grant.is_empty()
            && !self.relay
            && !self.listed
            && self.page.is_none()
            && self.handoff.is_none()
    }

    /// Records what a site grant that allowed the call, or a read left to the relay, leaves
    /// behind: the page a navigation opens, and the session handed to the relay.
    pub(crate) fn remember_grant(&self) {
        if let Some(page) = &self.page {
            page.remember();
        }
        if let Some(handoff) = &self.handoff {
            handoff.record();
        }
    }
}

impl std::ops::Deref for SiteSelectors {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.grant
    }
}

/// The site selectors that may answer `result`. Empty for any call a site grant cannot answer.
/// It opens the store to record the driver, so it runs before the read snapshot the lookup takes.
pub(super) fn selectors(context: &Context<'_>, result: &Object) -> SiteSelectors {
    let launch = super::review_request::browser::HookLaunch {
        workspace: Some(context.workspace),
        home_dir: Some(context.home_dir),
    };
    site_selectors(
        context.harness,
        context.payload,
        context.guard_home,
        launch,
        result,
    )
}

/// Whether `lookup` found the approval gate's block saved for exactly `selector`.
pub(crate) fn blocks(lookup: &Value, selector: &str) -> bool {
    saved_by_gate(lookup, selector, "block")
}

/// Clears the page the harness session remembered when the policy `edge` decided a call without
/// the browser review [`site_selectors`] reads. A call the policy allowed outright (a routine
/// browser lift or a saved exact-action allow) never reaches that step, yet a click or a
/// navigation it allowed may leave the page.
pub(crate) fn forget_unless_browser_review(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    edge: &[u8],
) {
    let reviewed = serde_json::from_slice::<Value>(edge).is_ok_and(|edge| {
        matches!(
            edge.pointer("/result/reason_code").and_then(Value::as_str),
            Some(BROWSER_REVIEW_CODE | BROWSER_REAPPROVAL_REASON)
        )
    });
    if !reviewed {
        page::forget(harness, payload, guard_home);
    }
}

/// Hands the session of a browser call the policy allowed with no review to Guard's relay, until a
/// relay is paired with it ([`relay::allowed_handoff`]).
pub(crate) fn hand_over_allowed(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: super::review_request::browser::HookLaunch<'_>,
    edge: &[u8],
) {
    let allowed = serde_json::from_slice::<Value>(edge).is_ok_and(|edge| {
        let action = edge.pointer("/result/minimum_action");
        matches!(action.and_then(Value::as_str), Some("allow" | "warn"))
    });
    if !allowed {
        return;
    }
    if let Some(handoff) = relay::allowed_handoff(harness, payload, guard_home, launch) {
        handoff.record();
    }
}

/// What the policy's answer `edge` to a tool call leaves for the session's later calls: the page a
/// call without a browser review may have left, and the handoff to the relay. Every route that
/// answers a hook runs it, or a session served by one route alone would never pair.
pub(crate) fn after_policy_answer(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: super::review_request::browser::HookLaunch<'_>,
    edge: &[u8],
) {
    forget_unless_browser_review(harness, payload, guard_home, edge);
    hand_over_allowed(harness, payload, guard_home, launch, edge);
}

/// [`after_policy_answer`] for an envelope the daemon sends, read before the envelope moves.
pub(crate) struct AnsweredCall {
    harness: String,
    payload: Map<String, Value>,
    guard_home: String,
    workspace: Option<String>,
    home_dir: String,
}

impl AnsweredCall {
    /// None for another event, and for Watch, where the call was not decided.
    pub(crate) fn of(envelope: &guard_contracts::GuardHookEnvelopeV2) -> Option<Self> {
        if envelope.recording_only
            || crate::edge::authoritative_event(envelope).ok()? != "PreToolUse"
        {
            return None;
        }
        Some(Self {
            harness: crate::edge::canonical_harness(&envelope.harness).ok()?,
            payload: envelope.raw_payload.as_object()?.clone(),
            guard_home: envelope.source.guard_home.clone(),
            workspace: envelope.source.cwd.clone(),
            home_dir: envelope.source.home_dir.clone(),
        })
    }

    pub(crate) fn after(&self, edge: &[u8]) {
        let launch = super::review_request::browser::HookLaunch {
            workspace: self.workspace.as_deref(),
            home_dir: Some(&self.home_dir),
        };
        after_policy_answer(&self.harness, &self.payload, &self.guard_home, launch, edge);
    }
}

/// [`selectors`] for a hook `payload`, shared with the daemon path's saved-approval step.
pub(crate) fn site_selectors(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: super::review_request::browser::HookLaunch<'_>,
    result: &Object,
) -> SiteSelectors {
    let reviewed = browser_review(result) && super::overridable(result);
    // A provider answer that upheld the review keeps the reason code, so the review it
    // held for this call is what says another layer asked.
    if !reviewed || provider_held(harness, payload) {
        page::forget(harness, payload, guard_home);
        return SiteSelectors::default();
    }
    let Some(intent) =
        super::review_request::browser::browser_intent(harness, payload, guard_home, launch)
    else {
        page::forget(harness, payload, guard_home);
        // The call that hands the browser to the person is no browser step, so it has no intent.
        return SiteSelectors {
            relay: relay::relay_answers(harness, payload, Path::new(guard_home))
                && relay::launch_relayed(harness, payload, guard_home, launch),
            ..SiteSelectors::default()
        };
    };
    let risks = relay::risks(&intent);
    let read = relay::untargeted_read(&intent, &risks).is_some();
    if !read {
        page::forget(harness, payload, guard_home);
    }
    let mut grant = site_grant_selectors(&intent, &risks);
    let scoped = (read && grant.is_empty())
        .then(|| page::scoped_read(harness, payload, guard_home, &intent))
        .flatten();
    if let Some(scoped) = &scoped {
        grant = site_grant_selectors(scoped, &risks);
    }
    let target = scoped.as_ref().unwrap_or(&intent);
    // The page the session opened may be on a site the settings block since then. No grant answers
    // that call: it keeps its review, or the relay refuses it.
    if target
        .as_object()
        .is_some_and(|target| crate::browser_team_hook::site_blocked(guard_home, target))
    {
        grant.clear();
    }
    let text = |key| target.get(key).and_then(Value::as_str);
    let deny = if grant.is_empty() {
        Vec::new()
    } else {
        call_deny_selectors(text("target_origin"), text("target_url"))
    };
    let relay = grant.is_empty()
        && relay::relay_decides(harness, payload, guard_home, launch, &intent, &risks);
    // A read left to the relay hands the session over too, so the relay can try the
    // `session-site` grant bound to the harness session the hook read.
    let (page, handoff) = if !grant.is_empty() {
        (
            page::navigation(harness, payload, guard_home, &intent),
            relay::handoff(harness, payload, guard_home, launch, &intent),
        )
    } else if relay {
        (
            None,
            relay::handoff(harness, payload, guard_home, launch, &intent),
        )
    } else {
        (None, None)
    };
    let listed = !grant.is_empty()
        && target
            .as_object()
            .is_some_and(|target| crate::browser_team_hook::listed(guard_home, target, &risks));
    SiteSelectors {
        deny,
        grant,
        relay,
        listed,
        page,
        handoff,
    }
}

/// Whether a provider answer raised or upheld the review this call holds (BP-T064 overlays).
fn provider_held(harness: &str, payload: &Map<String, Value>) -> bool {
    use crate::mcp_tool_policy_provider::hook;
    let session = hook::session_id_of(harness, payload);
    let call = hook::call_id_of(payload);
    !hook::held_signals(session.as_deref(), call.as_deref()).is_empty()
}

/// `result` allowed by a site grant.
pub(crate) fn granted(result: &Object) -> Object {
    let mut allowed = result.clone();
    for key in ["decision", "minimum_action", "policy_action"] {
        allowed.insert(key.to_owned(), json!("allow"));
    }
    allowed.insert("reason_code".to_owned(), json!(GRANT_REASON_CODE));
    allowed.insert("reason".to_owned(), json!(GRANT_REASON));
    allowed
}

/// `result` allowed by a list in the settings.
pub(crate) fn granted_by_list(result: &Object) -> Object {
    let mut allowed = granted(result);
    let reason = crate::browser_team_policy::LISTED;
    allowed.insert("reason".to_owned(), json!(reason));
    allowed
}

/// The accepted response when a site grant covers the call, or `None`.
pub(super) fn answer(
    context: &Context<'_>,
    connection: &Connection,
    result: &Object,
    selectors: &SiteSelectors,
) -> Result<Option<Value>, HookDirectDefer> {
    if selectors.relay {
        selectors.remember_grant();
        return render(context.harness, &relay::deferred(result), "accepted")
            .map(Some)
            .ok_or(HookDirectDefer::SavedDecision);
    }
    if denied(context, connection, &selectors.deny)? {
        return Ok(None);
    }
    if selectors.listed {
        selectors.remember_grant();
        return render(context.harness, &granted_by_list(result), "accepted")
            .map(Some)
            .ok_or(HookDirectDefer::SavedDecision);
    }
    // A grant the same agent was given for this site on another route counts too (BPN-T059).
    let elsewhere =
        crate::browser_agent_site_grants::elsewhere(connection, context.harness, &selectors.grant);
    let mut gate = crate::browser_own_gate::Gate::default();
    let mut used = Vec::new();
    for selector in selectors.grant.iter().chain(&elsewhere) {
        if !gate.reads(selector) {
            continue;
        }
        // Only a selector with a saved row is looked up, so a call no grant names reads as before.
        let saved = StoreShape {
            connection,
            harness: context.harness,
            artifact_id: selector,
        };
        if !saved.decided(None)? {
            continue;
        }
        let found = lookup::policy_lookup(context, connection, selector, None)?;
        if !covers(&found, selector) {
            continue;
        }
        used.push(selector);
        if !gate.answered_by(selector) {
            continue;
        }
        // A block saved while the grant was read still outranks it.
        if denied(context, connection, &selectors.deny)? {
            return Ok(None);
        }
        selectors.remember_grant();
        let home = Path::new(context.guard_home);
        crate::browser_live::grant_uses::used_soon(home, context.harness, used);
        return render(context.harness, &granted(result), "accepted")
            .map(Some)
            .ok_or(HookDirectDefer::SavedDecision);
    }
    Ok(None)
}

/// Whether a block is saved under any of `denies`.
fn denied(
    context: &Context<'_>,
    connection: &Connection,
    denies: &[String],
) -> Result<bool, HookDirectDefer> {
    for selector in denies {
        let saved = StoreShape {
            connection,
            harness: context.harness,
            artifact_id: selector,
        };
        if saved.decided(None)?
            && blocks(
                &lookup::policy_lookup(context, connection, selector, None)?,
                selector,
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `lookup` found the approval gate's allow saved for exactly `selector`.
pub(crate) fn covers(lookup: &Value, selector: &str) -> bool {
    saved_by_gate(lookup, selector, "allow")
}

fn saved_by_gate(lookup: &Value, selector: &str, action: &str) -> bool {
    if super::truthy(lookup.get("ignored_local_integrity")) {
        return false;
    }
    let Some(decision) = lookup.get("decision").and_then(Value::as_object) else {
        return false;
    };
    let text = |key| decision.get(key).and_then(Value::as_str);
    text("scope") == Some("artifact")
        && text("artifact_id") == Some(selector)
        && text("action") == Some(action)
        && text("source") == Some("approval-gate")
}

#[path = "hook_direct_site_grant_page.rs"]
pub(crate) mod page;

#[path = "hook_direct_site_grant_relay.rs"]
pub(crate) mod relay;

#[cfg(test)]
#[path = "hook_direct_site_grant_tests.rs"]
mod tests;

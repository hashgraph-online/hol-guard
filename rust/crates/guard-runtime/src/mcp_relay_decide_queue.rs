//! The proxy route of a decided call, and its approval-queue route under
//! `blocked_request_mode = "safe-alternative"`.
//!
//! A call that is neither allowed nor blocked takes the `queue` route, and
//! `_queue_approval_center_response` answers it by the blocked-request mode.
//! Under `safe-alternative` (the default) the proxy blocks the call with the
//! safe-alternative guidance, records the `policy-safe-alternative` block
//! receipt and leaves a silent inbox row (`record_unprompted_review`), which
//! the agent's answer never names. The resident answers that block, and the
//! daemon's evidence drain writes the receipt and the inbox row from the
//! queued evidence, as for any other block.
//!
//! Under `ask` the proxy first consults the native prompt and the client's
//! inline elicitation. The resident answers the native prompt from the
//! decision alone, and the route names the inline prompt as a need, which the
//! relay gathers by raising it on the client and deciding the call again with
//! the answer (`mcp_relay_decide_inline.rs`). An approved prompt forwards,
//! and may first save the allow it granted; a denied or invalid one blocks;
//! and a prompt that falls through, or a client that offers none, queues the
//! call's approval request (`mcp_relay_decide_ask.rs`). A binding whose
//! configs do not agree on the mode or the receipt redaction level defers
//! either way.

use super::{inline, Routed, ROUTE_UNSUPPORTED};
use crate::mcp_proxy_actions::TOOL_CATALOG_INCOMPLETE;
use crate::mcp_tool_policy_decision::Decision;
use guard_command::effect_decision::GuardAction;
use serde_json::{json, Value};

/// `blocked_request_mode`, under which the queue route blocks in place.
pub(super) const SAFE_ALTERNATIVE_MODE: &str = "safe-alternative";
/// The decision source `_queue_approval_center_response` records.
pub(super) const SAFE_ALTERNATIVE_SOURCE: &str = "policy-safe-alternative";
/// The binding and the session config leave the blocked-request mode unset,
/// so the queue route has no answer. Named apart from other unsupported
/// routes so the relay's notice says which setting is missing.
pub(super) const ROUTE_MODE_UNBOUND: &str = "mcp_relay_route_mode_unbound";
/// A safe-alternative block with no approval center to link its inbox row to.
pub(super) const ROUTE_CENTER_UNBOUND: &str = "mcp_relay_route_center_unbound";
/// A safe-alternative block with no receipt redaction level to write it with.
pub(super) const ROUTE_REDACTION_UNBOUND: &str = "mcp_relay_route_redaction_unbound";
/// The route names a fact other than the inline prompt, which only the
/// Python proxy can gather.
pub(super) const ROUTE_NEED_UNSUPPORTED: &str = "mcp_relay_route_need_unsupported";
/// The saved-allow gate replaced the decision, which only the Python proxy
/// routes.
pub(super) const ROUTE_GATE_DISABLED: &str = "mcp_relay_route_gate_disabled";
/// The route overrides the decision outside the observe-mode downgrade.
pub(super) const ROUTE_OVERRIDE_UNSUPPORTED: &str = "mcp_relay_route_override_unsupported";
/// A route that answers only a call with no pending approval, for a call
/// that has one.
pub(super) const ROUTE_PENDING_UNSUPPORTED: &str = "mcp_relay_route_pending_unsupported";
/// A route kind the resident does not answer.
pub(super) const ROUTE_KIND_UNSUPPORTED: &str = "mcp_relay_route_kind_unsupported";
/// The one fact the relay gathers itself, by raising the client's prompt.
const INLINE_NEED: &str = "inline_approval";
/// The one forward that also saves the allow it was granted.
const INLINE_APPROVED_SOURCE: &str = "inline-approved";

/// Applies the saved-allow gate to the decision before it is routed, as the
/// proxy replaces a gated decision: a saved approval the gate rejects (the
/// server has not advertised a complete tool catalog yet) leaves the action
/// the gate names, a rejected reuse and no pending approval to claim. The
/// route was already chosen for that decision, so the gate is then spent.
pub(super) fn apply_gate(proxy: &mut Value, decision: &mut Decision) -> Result<(), &'static str> {
    let gate = &proxy["gate"];
    if gate.get("disable") != Some(&Value::Bool(true)) {
        return Ok(());
    }
    let text = |key: &str| gate.get(key).and_then(Value::as_str);
    if text("approval_reuse_status") != Some("rejected")
        || text("approval_reuse_reason_code") != Some(TOOL_CATALOG_INCOMPLETE)
    {
        return Err(ROUTE_GATE_DISABLED);
    }
    let (Some(source), Some(summary)) = (text("source"), text("summary")) else {
        return Err(ROUTE_GATE_DISABLED);
    };
    decision.action = [
        GuardAction::Allow,
        GuardAction::Warn,
        GuardAction::Review,
        GuardAction::RequireReapproval,
        GuardAction::SandboxRequired,
        GuardAction::Block,
    ]
    .into_iter()
    .find(|action| Some(action.as_str()) == text("action"))
    .ok_or(ROUTE_GATE_DISABLED)?;
    decision.source = source.to_owned();
    decision.summary = summary.to_owned();
    decision.approval_reuse_status = Some("rejected");
    decision.approval_reuse_reason_code = Some(TOOL_CATALOG_INCOMPLETE.to_owned());
    decision.pending = None;
    decision.claim_disposition = None;
    proxy["gate"] = json!({"disable": false});
    Ok(())
}

/// The proxy route for a decided call, when it is a forward, a block, a
/// queue or an observe-forward, or a forward that first claims the pending
/// saved approval. The caller takes out the observe-mode downgrade first,
/// and passes the answer to the inline prompt it already raised.
pub(super) fn route(
    proxy: &Value,
    decision: &Decision,
    inline_answer: Option<inline::Reply>,
) -> Result<Routed, &'static str> {
    if proxy["gate"].get("disable") == Some(&Value::Bool(true)) {
        return Err(ROUTE_GATE_DISABLED);
    }
    let routed = &proxy["route"];
    if !routed["decision_override"].is_null() {
        return Err(ROUTE_OVERRIDE_UNSUPPORTED);
    }
    if let Some(need) = routed["need"].as_str() {
        // The inline prompt is the one fact the relay gathers; every other
        // need is a fact only the Python proxy holds.
        if need != INLINE_NEED {
            return Err(ROUTE_NEED_UNSUPPORTED);
        }
        return Ok(Routed::Elicit);
    }
    if !routed["need"].is_null() {
        return Err(ROUTE_NEED_UNSUPPORTED);
    }
    let route = &routed["route"];
    let text = |key: &str| route.get(key).and_then(Value::as_str).map(str::to_owned);
    let pending = decision.pending.is_some();
    match route.get("kind").and_then(Value::as_str) {
        Some("stored_block") if !pending => Ok(Routed::StoredBlock {
            // The tool-only route never carries a package request; the
            // package lane names its own stored tool block.
            package_request: false,
        }),
        Some("terminal") if !pending => Ok(Routed::Terminal {
            policy_action: text("policy_action").ok_or(ROUTE_UNSUPPORTED)?,
        }),
        Some("queue") if !pending => Ok(Routed::Queue {
            policy_action: text("policy_action").ok_or(ROUTE_UNSUPPORTED)?,
        }),
        // `mode = "observe"`, after its downgrade (`mcp_relay_decide_observe.rs`).
        Some("observe_forward") if !pending => Ok(Routed::ObserveForward),
        // The inline prompt denied the call, or answered it invalidly; the
        // reply the relay classified tells the block's reason apart.
        Some("inline_denied") if !pending => Ok(Routed::InlineDenied {
            source: inline_answer
                .and_then(inline::Reply::block_source)
                .ok_or(ROUTE_UNSUPPORTED)?,
        }),
        Some("allow_and_forward") => {
            let source = text("decision_source").ok_or(ROUTE_UNSUPPORTED)?;
            let policy_action = text("policy_action").ok_or(ROUTE_UNSUPPORTED)?;
            let remember = match route.get("remember") {
                Some(Value::Bool(false)) => false,
                // Only the forward an inline prompt approved saves the allow,
                // and `composio_requires_action_review` turns that off for the
                // tools whose every call is reviewed.
                Some(Value::Bool(true)) if source == INLINE_APPROVED_SOURCE => true,
                _ => return Err(ROUTE_UNSUPPORTED),
            };
            // `approval_decision=decision if route["pass_approval_decision"]`:
            // a pending decision is claimed before the forward.
            match (pending, route.get("pass_approval_decision")) {
                (false, _) => Ok(Routed::Forward {
                    source,
                    policy_action,
                    remember,
                }),
                (true, Some(Value::Bool(true))) => Ok(Routed::Claim {
                    source,
                    policy_action,
                }),
                _ => Err(ROUTE_UNSUPPORTED),
            }
        }
        Some("stored_block" | "terminal" | "queue" | "observe_forward" | "inline_denied") => {
            Err(ROUTE_PENDING_UNSUPPORTED)
        }
        _ => Err(ROUTE_KIND_UNSUPPORTED),
    }
}

/// The queue route as the bound blocked-request mode answers it: a
/// safe-alternative block, or a deferral for any other mode. A binding with
/// no approval center also defers: the resident writes the block's inbox row
/// and receipt only when it knows where the row links, and nothing else
/// records a relayed block it leaves behind.
pub(super) fn safe_alternative(
    blocked_request_mode: Option<&str>,
    redaction_level: Option<&str>,
    center: Option<&str>,
    policy_action: String,
) -> Result<Routed, &'static str> {
    match (blocked_request_mode, redaction_level, center) {
        (Some(SAFE_ALTERNATIVE_MODE), Some(level), Some(center)) => Ok(Routed::SafeAlternative {
            policy_action,
            redaction_level: level.to_owned(),
            center: Some(center.to_owned()),
        }),
        (None, _, _) => Err(ROUTE_MODE_UNBOUND),
        (Some(SAFE_ALTERNATIVE_MODE), None, _) => Err(ROUTE_REDACTION_UNBOUND),
        (Some(SAFE_ALTERNATIVE_MODE), _, None) => Err(ROUTE_CENTER_UNBOUND),
        _ => Err(ROUTE_UNSUPPORTED),
    }
}

/// The block that holds a call without asking. The settling finds an address for the row when the
/// binding names no center.
pub(super) fn quiet_hold(
    resolved: &super::Resolved,
    admitted: &super::Admitted,
    policy_action: String,
) -> Result<Routed, &'static str> {
    Ok(Routed::SafeAlternative {
        policy_action,
        redaction_level: resolved
            .redaction_level
            .clone()
            .ok_or(ROUTE_REDACTION_UNBOUND)?,
        center: admitted.binding.review.approval_center_origin.clone(),
    })
}

/// The message and data of `_queue_approval_center_response`'s
/// safe-alternative block.
pub(super) fn safe_alternative_block(
    tool: &str,
    server: &str,
    signals: &[String],
) -> (String, Value) {
    crate::mcp_proxy_package_answer::safe_alternative_block(tool, server, signals)
}

#[cfg(test)]
#[path = "mcp_relay_decide_queue_tests.rs"]
mod tests;

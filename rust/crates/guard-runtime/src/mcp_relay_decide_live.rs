//! Stop, pause, the ask cap and the browser strip for relayed calls (BPN-T068 to BPN-T071).
//!
//! A relay names its session on browser calls only (`noise_session`), so a call without one is
//! never held here. The refusal comes before every route, Watch mode included: the user stopped
//! this session, whatever Guard would have decided about the step. The cap comes last, in place of
//! the card the call would have raised.

use super::*;
use crate::browser_fill::Fill;
use crate::browser_live::call::{AskPlace, Call, Refusal, MCP_ROUTE};
use crate::browser_live::{control, now_unix};
use guard_contracts::McpToolPolicySubjectV1;
use rusqlite::Connection;

/// The facts of a browser call, or `None` for any other call.
pub(super) fn call(
    request: &McpRelayDecideRequestV1,
    subject: &McpToolPolicySubjectV1,
    page_url: Option<&str>,
) -> Result<Option<Call>, &'static str> {
    let Some(key) =
        crate::browser_grant_scope::session_ref_digest(request.noise_session.as_deref())
    else {
        return Ok(None);
    };
    let Some(intent) = crate::mcp_tool_policy_grants::browser_intent(subject)? else {
        return Ok(None);
    };
    let intent = serde_json::to_value(&intent).map_err(|_| IDENTITY_FAILED)?;
    let call = Call::of(
        Path::new(&request.guard_home),
        key,
        &request.build.harness,
        MCP_ROUTE,
        &intent,
        &crate::browser_grant_scope::arguments_map(&subject.arguments),
        page_url,
    );
    let folder = request.cwd.as_deref();
    Ok(call.map(|call| call.launched_from(&request.launcher_home, folder, &request.environment)))
}

/// Empties the sessions' read lists when the user forgot this device since they were filled. It
/// runs before the policy, which a list can answer.
pub(super) fn forget_lists(connection: Option<&Connection>) -> Result<(), &'static str> {
    if let Some(connection) = connection {
        let forgotten = crate::browser_live::history::forgets(connection);
        crate::browser_read_sites::forgotten(forgotten.map_err(|_| store::STORE_UNREADABLE)?);
    }
    Ok(())
}

/// The refusal a stop or a pause of this call's session leaves, or a stop of every session given
/// since its relay started. A state that cannot be read defers
/// the call, which the relay refuses.
pub(super) fn refusal(
    request: &McpRelayDecideRequestV1,
    connection: Option<&Connection>,
) -> Result<Option<Refusal>, &'static str> {
    let key = crate::browser_grant_scope::session_ref_digest(request.noise_session.as_deref());
    let (Some(connection), Some(key)) = (connection, key) else {
        return Ok(None);
    };
    let own = control::refusal(connection, &key, now_unix());
    let refusal = own.and_then(|own| match (own, request.browser_stops) {
        (None, Some(before)) if control::stops_of_all(connection)? > before => {
            Ok(Some((control::STOPPED_REASON, control::STOPPED_LINE)))
        }
        (own, _) => Ok(own),
    });
    refusal.map_err(|_| store::STORE_UNREADABLE)
}

/// What holds a call whose approval is about to be spent: the session was stopped, or a secret it
/// types was removed or moved to another site since the card (BPN-T074).
pub(super) fn claim_refusal(
    request: &McpRelayDecideRequestV1,
    connection: &Connection,
) -> Result<Option<Refusal>, &'static str> {
    if let Some(held) = refusal(request, Some(connection))? {
        return Ok(Some(held));
    }
    Ok(page::fill(request).as_ref().and_then(Fill::refusal))
}

/// The place this call's ask takes in its session, kept once its card is the call's answer, or the
/// refusal that replaces the card of an ask past the cap. `None` for a call that is not counted.
pub(super) fn over_cap(
    request: &McpRelayDecideRequestV1,
    resolved: &Resolved,
) -> Result<Option<AskPlace>, Refusal> {
    let Some(call) = resolved.live.as_ref() else {
        return Ok(None);
    };
    let cap = crate::guard_config_load::browser_ask_cap(Path::new(&request.guard_home));
    call.over_cap(cap).map(Some)
}

/// Blocks the call with the refusal's plain line and records the block.
pub(super) fn refuse(
    request: &McpRelayDecideRequestV1,
    resolved: &mut Resolved,
    refusal: Refusal,
    policy_store: &PolicySnapshotStore,
) -> Result<Answer, &'static str> {
    let (reason, line) = refusal;
    if let Some(call) = resolved.live.as_ref() {
        call.refused_soon();
    }
    let decision = &mut resolved.decision;
    decision.action = guard_command::effect_decision::GuardAction::Block;
    decision.source = reason.to_owned();
    decision.summary = line.to_owned();
    decision.pending = None;
    decision.claim_disposition = None;
    let routed = Routed::Terminal {
        policy_action: "block".to_owned(),
    };
    settlement::settle(request, resolved, routed, None, policy_store)
        .map(|_| answer(request, refusal))
}

/// The block that carries the refusal to the agent.
pub(super) fn answer(request: &McpRelayDecideRequestV1, (reason, line): Refusal) -> Answer {
    let (tool, server) = (&request.build.tool_name, &request.build.server_name);
    Answer::Block {
        message: format!("HOL Guard blocked tool call {tool} from {server}. {line}"),
        data: serde_json::json!({
            "approvalRequests": [],
            "guardPolicyAction": "block",
            "guardReasonCode": reason,
        }),
    }
}

#[cfg(test)]
#[path = "mcp_relay_decide_live_tests.rs"]
mod tests;

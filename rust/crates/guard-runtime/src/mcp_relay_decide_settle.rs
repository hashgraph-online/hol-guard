//! Settle a routed answer: the evidence it queues or holds and the reply.

use super::package_route::ToolLeg;
use super::*;
use crate::browser_leak::REASON_CODE;
use crate::browser_team_policy;
use serde_json::json;
use std::path::Path;
use std::time::Instant;

const DEFAULT_APPROVAL_CENTER_ORIGIN: &str = "http://127.0.0.1:4781";

pub(super) fn approval_center_origin(guard_home: &str, bound: Option<&str>) -> String {
    live_approval_center_origin(guard_home, bound)
        .unwrap_or_else(|| DEFAULT_APPROVAL_CENTER_ORIGIN.to_owned())
}

/// The bound origin, or else the port the authenticated daemon state records.
/// A binding published before the daemon recorded where it listens carries no
/// origin until the next publication, while the daemon already serves reviews
/// there. `None` only when neither names one, never the default address.
pub(super) fn live_approval_center_origin(guard_home: &str, bound: Option<&str>) -> Option<String> {
    if let Some(bound) = bound.filter(|origin| !origin.trim().is_empty()) {
        return Some(bound.to_owned());
    }
    crate::daemon_policy_authority::load_authenticated_daemon_state(Path::new(guard_home)).and_then(
        |state| {
            state
                .get("port")
                .and_then(Value::as_u64)
                .filter(|port| (1..=u64::from(u16::MAX)).contains(port))
                .map(|port| format!("http://127.0.0.1:{port}"))
        },
    )
}

/// Answer a forward or block route and queue or hold its evidence; a claimed
/// call's evidence also carries what the post-claim check appended.
pub(super) fn settle(
    request: &McpRelayDecideRequestV1,
    resolved: &Resolved,
    routed: Routed,
    evidence_append: Option<Vec<Value>>,
    policy_store: &PolicySnapshotStore,
) -> Result<Answer, &'static str> {
    let (identity, decision) = (&resolved.identity, &resolved.decision);
    let harness = request.build.harness.as_str();
    let tool = &request.build.tool_name;
    let server = &request.build.server_name;
    // The session remembers what a browser call did only once its answer is settled.
    let leaving = crate::browser_leak::relay::Relayed::of_request(request);
    let mut review = None;
    let mut approval = None;
    let mut remembered = false;
    let mut opened = None;
    let mut acted = None;
    let mut filled = None;
    let mut used = None;
    // Whether a blocked call was held without asking anyone. `Terminal` counts where it is decided.
    let held = match &routed {
        Routed::SafeAlternative { .. } | Routed::StoredBlock { .. } => Some(true),
        Routed::Asked { .. } | Routed::InlineDenied { .. } => Some(false),
        _ => None,
    };
    let (blocked, outcome, source, policy_action) = match routed {
        Routed::Forward {
            source,
            policy_action,
            remember,
        } => {
            // The artifact allow the inline prompt approved, which the drain
            // saves before it records the forward.
            if remember {
                remembered = true;
            }
            // A step Watch mode only observed was never allowed, so it lists nothing.
            let allowed = source != package_observe::OBSERVE_SOURCE;
            // A site a settings list allows is asked about again once it leaves the list.
            let listed = decision.summary == browser_team_policy::LISTED;
            opened = resolved.opened.as_ref().filter(|_| allowed && !listed);
            acted = resolved.live.as_ref().map(|call| (call, allowed));
            filled = resolved.fill.as_ref().filter(|_| allowed);
            used = resolved.used.as_ref().filter(|_| allowed);
            (None, "forward", source, policy_action)
        }
        Routed::Terminal { policy_action } => {
            // A refusal the settings gave names its setting, so the user knows what to change.
            let refused = browser_team_policy::refusal_of(&decision.summary);
            let answer = refused.map_or_else(
                || Answer::Block {
                    message: crate::mcp_proxy_package_answer::terminal_tool_message(
                        tool,
                        server,
                        &policy_action,
                        &decision.signals,
                    ),
                    data: json!({"approvalRequests": [], "guardPolicyAction": policy_action}),
                },
                |refusal| live::answer(request, refusal),
            );
            (
                Some(answer),
                "block",
                "policy-block".to_owned(),
                policy_action,
            )
        }
        Routed::StoredBlock { package_request } => (
            Some(Answer::Block {
                message: crate::mcp_proxy_package_answer::stored_tool_block_message(
                    tool,
                    server,
                    package_request,
                ),
                data: json!({"approvalRequests": [], "guardPolicyAction": "block"}),
            }),
            "block",
            "policy-block".to_owned(),
            "block".to_owned(),
        ),
        Routed::SafeAlternative {
            policy_action,
            redaction_level,
            center,
        } => {
            // The center lets the resident write the row itself; the daemon
            // links a row to its own origin and ignores it.
            let mut fields = json!({"redaction_level": redaction_level});
            fields["approval_center_url"] = json!(approval_center_origin(
                &request.guard_home,
                center.as_deref()
            ));
            if let Some(setup) = resolved.connector_setup.as_ref() {
                if let Some(group) = setup.get("queue_group_id").and_then(Value::as_str) {
                    fields["queue_group_id"] = json!(group);
                }
            }
            // The silent row files the page and session the call was judged
            // on, as a prompted row does, so its card can offer the site.
            let projected = super::ask_row::project(request, &identity.artifact).ok();
            if let Some(intent) = projected.and_then(|found| found.browser_intent) {
                fields["browser_intent"] = intent;
            }
            review = Some(fields);
            let (message, data) = queue::safe_alternative_block(tool, server, &decision.signals);
            let (message, mut data) = (message, data);
            let message = if resolved.connector_setup.is_some() {
                crate::blocked_request_mode::connector_setup_reason_for(
                    server,
                    "mcp",
                    false,
                    &[],
                    false,
                    false,
                )
            } else {
                message
            };
            if resolved.connector_setup.is_some() {
                data["guardReasonCode"] =
                    Value::String("runtime_tool_call_connector_setup_required".to_owned());
            }
            // The agent is told what would leave and what to do instead.
            let leaves = decision.source == crate::browser_leak::REASON_CODE;
            let message = if leaves {
                data["guardReasonCode"] = json!(crate::browser_leak::REASON_CODE);
                decision.summary.clone()
            } else {
                message
            };
            (
                Some(Answer::Block { message, data }),
                "block",
                queue::SAFE_ALTERNATIVE_SOURCE.to_owned(),
                policy_action,
            )
        }
        Routed::Asked {
            policy_action,
            message,
            data,
            approval: raised,
        } => {
            approval = Some(raised);
            let message = if resolved.connector_setup.is_some() {
                crate::blocked_request_mode::connector_setup_reason_for(
                    server,
                    "mcp",
                    true,
                    &[],
                    false,
                    false,
                )
            } else {
                message
            };
            let mut data = data;
            if resolved.connector_setup.is_some() {
                data["guardReasonCode"] =
                    Value::String("runtime_tool_call_connector_setup_required".to_owned());
            }
            (
                Some(Answer::Block { message, data }),
                "block",
                ask::APPROVAL_PENDING_SOURCE.to_owned(),
                policy_action,
            )
        }
        Routed::InlineDenied { source } => (
            Some(Answer::Block {
                message: inline::block_message(source, tool, server),
                data: json!({"approvalRequests": [], "guardPolicyAction": "block"}),
            }),
            "block",
            source.to_owned(),
            "block".to_owned(),
        ),
        Routed::Claim { .. } | Routed::Queue { .. } | Routed::ObserveForward | Routed::Elicit => {
            return Err(ROUTE_UNSUPPORTED)
        }
    };
    let mut evidence = json!({
        "kind": "mcp_tool_call",
        "harness": harness,
        "outcome": outcome,
        "decision_source": source,
        "policy_action": policy_action,
        "tool_name": tool,
        "params": request.params,
        // The arguments in host key order, which the decoded params lost.
        "arguments": serde_json::to_value(&request.arguments).map_err(|_| IDENTITY_FAILED)?,
        "identity": serde_json::to_value(identity).map_err(|_| IDENTITY_FAILED)?,
        "decision": decision.to_value(),
    });
    // `allow_tool_call(remember=True, emit_runtime_evidence=False)`, which the
    // drain performs before the forward's own record.
    if remembered {
        evidence["remember"] = json!(true);
    }
    if let Some(append) = evidence_append {
        evidence["evidence_append"] = Value::Array(append);
    }
    // The silent inbox row the drain writes after the block receipt.
    if let Some(review) = review {
        evidence["review"] = review;
    }
    // The approval-center surface the proxy raises once the row is written.
    if let Some(approval) = approval {
        evidence["approval"] = approval;
    }
    match blocked {
        // The relay commits the ticket once the child answered the forward.
        None => policy_store
            .mcp_relay_pending()
            .hold(evidence, Instant::now())
            .map(|ticket| {
                if let Some(call) = &leaving {
                    call.ran();
                }
                // Only a forward the relay may really make lists its site.
                if let Some(opened) = opened {
                    opened.remember();
                }
                match acted {
                    Some((call, true)) => {
                        call.acted_soon();
                        if filled.is_some_and(crate::browser_fill::Fill::types) {
                            let pending = policy_store.mcp_relay_pending();
                            pending.note_fill(&ticket, call.clone());
                        }
                    }
                    Some((call, false)) => call.watched_soon(),
                    None => {}
                }
                if let Some(used) = used {
                    policy_store
                        .mcp_relay_pending()
                        .note_use(&ticket, used.clone());
                }
                if let Some(filled) = filled {
                    filled.approved(Path::new(&request.guard_home));
                }
                Answer::Forward {
                    ticket,
                    site_grant: page::granted_on_confirmed(decision),
                    sign_in: page::signs_in(decision),
                }
            })
            .ok_or(EVIDENCE_FULL),
        Some(block) if policy_store.direct_evidence().offer(evidence) => {
            if let (Some(held), Some(call)) = (held, resolved.live.as_ref()) {
                call.answered_soon(held);
            }
            if let Some(call) = &leaving {
                call.refused();
            }
            if let Some(call) = leaving.filter(|_| decision.source == REASON_CODE) {
                call.held(&decision.summary);
            }
            Ok(block)
        }
        Some(_) => Err(EVIDENCE_FULL),
    }
}

/// A queued approval row is answered with a block whose receipt the direct
/// evidence queue must take. The row is only written while that queue has
/// room to spare, so a full queue defers before the row exists rather than
/// leaving a pending request no receipt or answer names.
pub(super) fn room_for_row(policy_store: &PolicySnapshotStore) -> Result<(), &'static str> {
    if policy_store.direct_evidence().has_headroom() {
        Ok(())
    } else {
        Err(EVIDENCE_FULL)
    }
}

/// Answer one decided package call.
///
/// A leg the package policy decided is answered here and queues the receipt
/// the drain writes it from: the package request's own, not the tool call's.
/// A leg the tool policy decided is the plain tool-policy response the proxy
/// renders for any other call, so it goes through `settle` and leaves the
/// ordinary `mcp_tool_call` receipt against the tool artifact. The decision it
/// is answered under is `resolved.decision`, which is the re-resolution the
/// lane composed from: both are `run_policy` over the same subject on the
/// snapshot this decide still holds.
pub(super) fn settle_package(
    request: &McpRelayDecideRequestV1,
    admitted: &Admitted,
    resolved: &Resolved,
    packaged: &package_leg::Packaged,
    policy_store: &PolicySnapshotStore,
) -> Result<Answer, &'static str> {
    let queued;
    // The block an ask row is answered with is the only record naming that
    // row, so its receipt's room is promised before the row is written.
    let mut reserved = None;
    let mut held = None;
    let answer = match &packaged.outcome {
        package_lane::PackageOutcome::Answered(answer) => answer,
        // The row the bound `ask` mode writes reads the store this holds, so
        // the answer is only completed here.
        package_lane::PackageOutcome::AskPackage(asked) => {
            room_for_row(policy_store)?;
            reserved = Some(
                policy_store
                    .direct_evidence()
                    .reserve()
                    .ok_or(EVIDENCE_FULL)?,
            );
            queued = package_ask::queue(request, admitted, resolved, &packaged.artifact, asked)?;
            &queued
        }
        // So do the observed rows the forward is queued with, which the
        // answer carries the notices of once they are written.
        package_lane::PackageOutcome::ObservePackage { answer, observed } => {
            room_for_row(policy_store)?;
            // The forward the observed rows ride on is held only after they
            // are written, so its slot is promised first.
            held = Some(
                policy_store
                    .mcp_relay_pending()
                    .reserve(Instant::now())
                    .ok_or(EVIDENCE_FULL)?,
            );
            queued = package_observe::queue(
                request,
                admitted,
                resolved,
                &packaged.artifact,
                answer,
                observed,
            )?;
            &queued
        }
        // Nothing is answered and nothing is written: the rows are held
        // against a ticket, and the call is decided again once the claim that
        // spends them commits.
        package_lane::PackageOutcome::ClaimPackage(leg) => {
            let claimed = package_claim::claimed(leg, resolved, &packaged.artifact)?;
            let context = PackageClaimContext {
                request: request.clone(),
                admitted: admitted.clone(),
                claimed,
            };
            return policy_store
                .mcp_relay_claims()
                .hold(HeldClaim::Package(context), Instant::now())
                .map(|ticket| Answer::Claim { ticket })
                .ok_or(EVIDENCE_FULL);
        }
        package_lane::PackageOutcome::ToolLeg(leg) => {
            let routed = match leg {
                ToolLeg::StoredBlock => Routed::StoredBlock {
                    package_request: true,
                },
                ToolLeg::Terminal { policy_action } => Routed::Terminal {
                    policy_action: policy_action.clone(),
                },
                ToolLeg::Queue { policy_action } => {
                    let mode = admitted.blocked_request_mode();
                    match mode {
                        Some(ASK_MODE) => {
                            room_for_row(policy_store)?;
                            ask::queue(request, admitted, resolved, policy_action.clone())?
                        }
                        _ => queue::safe_alternative(
                            mode,
                            resolved.redaction_level.as_deref(),
                            admitted.binding.review.approval_center_origin.as_deref(),
                            policy_action.clone(),
                        )?,
                    }
                }
            };
            return settle(request, resolved, routed, None, policy_store);
        }
    };
    let identity = serde_json::to_value(&resolved.identity).map_err(|_| IDENTITY_FAILED)?;
    let center = answer.redaction_level.as_ref().map(|_| {
        approval_center_origin(
            &request.guard_home,
            admitted.binding.review.approval_center_origin.as_deref(),
        )
    });
    let evidence = package_receipt::record(
        request,
        &identity,
        &resolved.decision,
        &packaged.artifact,
        &packaged.workspace,
        answer,
        center.as_deref(),
    )?;
    let mut evidence = evidence;
    // The forward an inline approval led to, as `_record_package_forward`
    // records it. The observed forward is recorded without it.
    let forwarded =
        answer.block.is_none() && answer.decision_source != package_observe::OBSERVE_SOURCE;
    if let Some(remembered) = request.inline.remembered.as_ref().filter(|_| forwarded) {
        package_prompt::mark_forward(remembered, &mut evidence);
    }
    match answer.block.clone() {
        // As for a tool call, the relay commits the ticket once the child
        // answered the forward.
        None => match held {
            Some(slot) => slot.hold(evidence, Instant::now()),
            None => policy_store
                .mcp_relay_pending()
                .hold(evidence, Instant::now()),
        }
        .map(|ticket| Answer::Forward {
            ticket,
            site_grant: false,
            sign_in: false,
        })
        .ok_or(EVIDENCE_FULL),
        Some((message, data)) => {
            let offered = match reserved {
                // As the queue's own `offer`, a relay record carries no
                // direct answer's activity.
                Some(slot) => slot.offer(evidence, false),
                None => policy_store.direct_evidence().offer(evidence),
            };
            if offered {
                Ok(Answer::Block { message, data })
            } else {
                Err(EVIDENCE_FULL)
            }
        }
    }
}

#[cfg(test)]
#[path = "mcp_relay_decide_settle_tests.rs"]
mod tests;

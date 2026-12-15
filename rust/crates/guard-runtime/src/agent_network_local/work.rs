use super::core::{gate, load, now, save};
use super::delivery::is_digest;
use super::*;

mod controls;
#[cfg(feature = "agent_network_mls")]
mod dispatch;
#[cfg(feature = "agent_network_mls")]
mod launch;
pub(super) use controls::{Control, Executor};
#[cfg(feature = "agent_network_mls")]
pub(crate) use dispatch::{host, needs_sync, sync_work};
mod incoming;
pub(super) use incoming::Origin;
#[cfg(feature = "agent_network_mls")]
pub(super) use incoming::{offer_deadline, reviewed_request};

pub(crate) fn work_request(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    store_work_request(home, body)
}

fn store_work_request(home: &Path, body: &Value) -> (u16, Value) {
    let request: guard_contracts::AgentNetworkWorkRequestV1 =
        match serde_json::from_value(body.clone()) {
            Ok(request) => request,
            Err(_) => return (400, json!({"error":"validation_failed"})),
        };
    if request.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    if let Some(existing) = state
        .work
        .iter()
        .find(|item| item.request.work_id == request.work_id)
    {
        if existing.origin.is_some() || existing.request != request {
            return (409, json!({"error":"work_idempotency_conflict"}));
        }
        return (
            202,
            json!({
                "work_id": existing.request.work_id,
                "mode": existing.request.mode,
                "state": existing.state,
                "result_digest": existing.result_digest,
                "deduplicated": true,
                "execution": "ordinary_guard_approval_required",
                "plaintext": false,
            }),
        );
    }
    if request.work_id.starts_with("peer-") {
        return (400, json!({"error":"validation_failed"}));
    }
    match chrono::DateTime::parse_from_rfc3339(&request.deadline_at) {
        Ok(deadline) if deadline > chrono::Utc::now() => {}
        Ok(_) => return (409, json!({"error":"work_expired"})),
        Err(_) => return (400, json!({"error":"validation_failed"})),
    }
    if state.work.len() >= 1000 {
        return (429, json!({"error":"work_quota"}));
    }
    state.work.push(incoming::pending(request.clone(), None));
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        202,
        json!({
            "work_id": request.work_id,
            "mode": request.mode,
            "state": "awaiting_approval",
            "deduplicated": false,
            "execution": "ordinary_guard_approval_required",
            "plaintext": false,
        }),
    )
}

pub(crate) fn list_work(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    (
        200,
        json!({"items": state.work.iter().map(|item| json!({
            "work_id": item.request.work_id,
            "origin": item.origin,
            "mode": item.request.mode,
            "capability_pack_digest": item.request.capability_pack_digest,
            "state": item.state,
            "pending_control": controls::pending(item),
            "budget_units": item.request.budget_units,
            "deadline_at": item.request.deadline_at,
            "result_digest": item.result_digest,
            "created_at": item.created_at,
            "updated_at": item.updated_at,
        })).collect::<Vec<_>>(), "plaintext": false}),
    )
}

pub(crate) fn work_action(home: &Path, work_id: &str, action: &str, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if work_id.is_empty()
        || work_id.len() > 256
        || !work_id
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
    {
        return (400, json!({"error":"validation_failed"}));
    }
    if action == "start" {
        #[cfg(feature = "agent_network_mls")]
        return launch::reconcile(home, work_id, body);
        #[cfg(not(feature = "agent_network_mls"))]
        return (404, json!({"error":"not_found"}));
    }
    #[cfg(feature = "agent_network_mls")]
    if matches!(action, "control-receipt" | "result") {
        return launch::confirm_outcome(home, work_id, action, body);
    }
    update_work(home, work_id, action, body)
}

fn update_work(home: &Path, work_id: &str, action: &str, body: &Value) -> (u16, Value) {
    update_work_with_wake(
        home,
        work_id,
        action,
        body,
        #[cfg(feature = "agent_network_mls")]
        controls::wake_resident,
    )
}

fn update_work_with_wake(
    home: &Path,
    work_id: &str,
    action: &str,
    body: &Value,
    #[cfg(feature = "agent_network_mls")] notify: impl FnOnce(&Path),
) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let Some(index) = state
        .work
        .iter()
        .position(|item| item.request.work_id == work_id)
    else {
        return (404, json!({"error":"not_found"}));
    };
    if action == "start"
        && state.work.iter().enumerate().any(|(other, w)| {
            other != index
                && (w
                    .executor
                    .as_ref()
                    .is_some_and(|executor| executor.same_run(body))
                    || w.handoff_digest
                        .as_deref()
                        .is_some_and(|d| body["handoff_digest"] == d))
        })
    {
        return (409, json!({"error":"work_handoff_conflict"}));
    }
    #[cfg(feature = "agent_network_mls")]
    let wake = controls::needs_wake(&state.work[index], action);
    if let Some(answer) = controls::handle(home, &mut state, index, action, body) {
        #[cfg(feature = "agent_network_mls")]
        if wake && answer.0 == 202 {
            // The resident reads the saved journal itself. Never hold the writer
            // lock across IPC or treat a successful wake as a control receipt.
            drop(_state_lock);
            notify(home);
        }
        return answer;
    }
    let (next, result_digest) = {
        let work = &mut state.work[index];
        // A relay proposal cannot use the local executor's digest-only journal route.
        if work.origin.is_some() && matches!(action, "approve" | "start") {
            return (409, json!({"error":"work_local_review_required"}));
        }
        let deadline = chrono::DateTime::parse_from_rfc3339(&work.request.deadline_at);
        let expired = deadline
            .as_ref()
            .is_ok_and(|deadline| *deadline <= chrono::Utc::now());
        if matches!(action, "approve" | "start") {
            if deadline.is_err() {
                return (400, json!({"error":"validation_failed"}));
            }
            if expired {
                return (409, json!({"error":"work_expired"}));
            }
        }
        let next = match action {
            "approve" => {
                if work.state != "awaiting_approval" {
                    return (409, json!({"error":"work_state_conflict"}));
                }
                let approval = body
                    .get("approval_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let Some(effect) = body["effect_digest"].as_str().filter(|d| is_digest(d)) else {
                    return (400, json!({"error":"validation_failed"}));
                };
                if !is_digest(approval) {
                    return (400, json!({"error":"validation_failed"}));
                }
                work.approval_digest = Some(approval.into());
                work.approved_effect = Some(effect.into());
                "approved"
            }
            "start" => {
                if work.state != "approved" {
                    return (409, json!({"error":"work_state_conflict"}));
                }
                let approval = body
                    .get("approval_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if work.approval_digest.as_deref() != Some(approval) || !is_digest(handoff) {
                    return (400, json!({"error":"validation_failed"}));
                }
                let Some(executor) = Executor::from_start(body) else {
                    return (400, json!({"error":"validation_failed"}));
                };
                if work.approved_effect.as_deref() != body["effect_digest"].as_str() {
                    return (409, json!({"error":"work_handoff_conflict"}));
                }
                work.executor = Some(executor);
                work.handoff_digest = Some(handoff.into());
                "running"
            }
            "cancel" if matches!(work.state.as_str(), "awaiting_approval" | "approved") => {
                "canceled"
            }
            "expire" if matches!(work.state.as_str(), "awaiting_approval" | "approved") => {
                if expired {
                    "expired"
                } else {
                    return (409, json!({"error":"work_not_expired"}));
                }
            }
            "result" if work.state == "running" => {
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let result = body
                    .get("result_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if work.handoff_digest.as_deref() != Some(handoff)
                    || !is_digest(result)
                    || !(controls::matches_executor(work, body)
                        || controls::legacy_handoff(work, body))
                {
                    return (409, json!({"error":"work_handoff_conflict"}));
                }
                work.control = None;
                work.result_digest = Some(result.into());
                "completed"
            }
            _ => return (409, json!({"error":"work_state_conflict"})),
        };
        work.state = next.into();
        work.updated_at = now();
        (next, work.result_digest.clone())
    };
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"work_id":work_id,"state":next,"result_digest":result_digest,"plaintext":false}),
    )
}

#[cfg(test)]
mod tests;

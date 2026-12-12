use super::core::{gate, load, now, save};
use super::delivery::is_digest;
use super::*;

mod controls;
#[cfg(feature = "agent_network_mls")]
mod launch;
pub(super) use controls::{Control, Executor};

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
        if existing.request != request {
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
    match chrono::DateTime::parse_from_rfc3339(&request.deadline_at) {
        Ok(deadline) if deadline > chrono::Utc::now() => {}
        Ok(_) => return (409, json!({"error":"work_expired"})),
        Err(_) => return (400, json!({"error":"validation_failed"})),
    }
    if state.work.len() >= 1000 {
        return (429, json!({"error":"work_quota"}));
    }
    let timestamp = now();
    state.work.push(WorkRecord {
        request: request.clone(),
        state: "awaiting_approval".into(),
        approval_digest: None,
        approved_effect: None,
        handoff_digest: None,
        executor: None,
        control: None,
        result_digest: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    });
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
            "mode": item.request.mode,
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
    if let Some(answer) = controls::handle(home, &mut state, index, action, body) {
        return answer;
    }
    let (next, result_digest) = {
        let work = &mut state.work[index];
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
mod tests {
    use super::*;

    fn work_request_for(deadline: &str) -> Value {
        json!({
            "schema_version": guard_contracts::AGENT_NETWORK_WORK_SCHEMA_V1,
            "work_id": "reviewed work",
            "mode": "plan",
            "capability_pack_digest": "a".repeat(64),
            "budget_units": 25,
            "deadline_at": deadline,
            "cancellation_digest": "b".repeat(64),
        })
    }

    #[test]
    fn work_retries_require_the_same_request_and_new_work_needs_a_live_deadline() {
        let home = tempfile::tempdir().unwrap();
        let request = work_request_for("2099-01-01T00:00:00Z");
        assert_eq!(
            store_work_request(home.path(), &work_request_for("next week")).0,
            400
        );
        assert_eq!(
            store_work_request(home.path(), &work_request_for("2020-01-01T00:00:00Z")).0,
            409
        );
        let (status, receipt) = store_work_request(home.path(), &request);
        assert_eq!(status, 202);
        assert_eq!(receipt["deduplicated"], false);
        let (status, replay) = store_work_request(home.path(), &request);
        assert_eq!(status, 202);
        assert_eq!(replay["deduplicated"], true);

        let mut changed = request;
        changed["budget_units"] = json!(30);
        assert_eq!(
            store_work_request(home.path(), &changed),
            (409, json!({"error":"work_idempotency_conflict"}))
        );
        let state = load(home.path());
        assert_eq!(state.work.len(), 1);
        assert_eq!(state.work[0].request.budget_units, 25);
    }

    #[test]
    fn legacy_approval_requires_fresh_effect_review_before_start() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let request = work_request_for("2099-01-01T00:00:00Z");
        assert_eq!(store_work_request(home, &request).0, 202);
        let mut state = load(home);
        state.work[0].state = "approved".into();
        state.work[0].approval_digest = Some("a".repeat(64));
        save(home, &state).unwrap();

        let call = |action, body: &Value| update_work(home, "reviewed work", action, body);
        let mut binding = json!({"approval_digest":"a".repeat(64),"handoff_digest":"b".repeat(64),
            "run_digest":"c".repeat(64),"effect_digest":"d".repeat(64)});
        assert_eq!(call("start", &binding).0, 409);
        let replay = store_work_request(home, &request).1;
        assert_eq!(replay["state"], "awaiting_approval");
        assert_eq!(replay["deduplicated"], true);
        assert!(load(home).work[0].approval_digest.is_none());
        binding["approval_digest"] = json!("e".repeat(64));
        assert_eq!(call("approve", &binding).0, 200);
        assert_eq!(call("start", &binding).1["state"], "running");
    }

    #[test]
    fn legacy_runs_retain_handoff_bound_results_and_controls() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let request = work_request_for("2099-01-01T00:00:00Z");
        assert_eq!(store_work_request(home, &request).0, 202);
        let mut state = load(home);
        state.work[0].state = "running".into();
        state.work[0].approval_digest = Some("a".repeat(64));
        state.work[0].handoff_digest = Some("b".repeat(64));
        save(home, &state).unwrap();
        let call = |action, body: &Value| update_work(home, "reviewed work", action, body);
        let mut result = json!({"handoff_digest":"c".repeat(64),"result_digest":"d".repeat(64)});
        assert_eq!(call("result", &result).0, 409);
        result["handoff_digest"] = json!("b".repeat(64));
        assert_eq!(call("result", &result).1["state"], "completed");

        state.work[0].state = "paused".into();
        save(home, &state).unwrap();
        assert_eq!(call("stop", &json!({})).0, 202);
        assert_eq!(call("control", &result).0, 409);
        let mut binding = json!({"handoff_digest":"b".repeat(64),"approval_digest":"a".repeat(64)});
        binding["control_id"] = call("control", &binding).1["control"]["id"].clone();
        binding["action"] = json!("stop");
        binding["state"] = json!("stopped");
        assert_eq!(call("control-receipt", &binding).1["state"], "stopped");
    }

    #[test]
    fn control_needs_a_matching_executor_receipt_across_reloads() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let mut request = work_request_for("2099-01-01T00:00:00Z");
        let call = |action, body: &Value| update_work(home, "reviewed work", action, body);
        assert_eq!(store_work_request(home, &request).0, 202);
        let mut binding = json!({"approval_digest":"a".repeat(64),"handoff_digest":"b".repeat(64),
            "run_digest":"c".repeat(64),"effect_digest":"d".repeat(64)});
        assert_eq!(call("approve", &binding).0, 200);
        let mut changed = binding.clone();
        changed["effect_digest"] = json!("f".repeat(64));
        assert_eq!(call("start", &changed).0, 409);
        assert_eq!(call("start", &binding).0, 200);
        let legacy = json!({"handoff_digest":"b".repeat(64),"result_digest":"d".repeat(64)});
        assert_eq!(call("result", &legacy).0, 409);
        request["work_id"] = json!("different");
        assert_eq!(store_work_request(home, &request).0, 202);
        assert_eq!(update_work(home, "different", "approve", &binding).0, 200);
        assert_eq!(update_work(home, "different", "start", &binding).0, 409);
        let pending = call("pause", &json!({}));
        assert_eq!(pending.0, 202);
        assert_eq!(pending.1["state"], "running");
        assert_eq!(pending.1["pending_control"]["action"], "pause");
        assert!(!pending.1.to_string().contains(&"c".repeat(64)));
        assert_eq!(pending, call("pause", &json!({})));
        let control = call("control", &binding).1;
        assert_eq!(control["control"]["action"], "pause");
        binding["control_id"] = control["control"]["id"].clone();
        binding["action"] = json!("pause");
        binding["state"] = json!("paused");
        for field in [
            "run_digest",
            "handoff_digest",
            "effect_digest",
            "control_id",
            "action",
            "state",
        ] {
            let mut forged = binding.clone();
            forged[field] = json!("e".repeat(64));
            assert_eq!(call("control-receipt", &forged).0, 409);
        }
        let receipt = call("control-receipt", &binding);
        assert_eq!(receipt.1["state"], "paused");
        assert_eq!(receipt, call("control-receipt", &binding));
        let mut changed = binding.clone();
        changed["state"] = json!("stopped");
        assert_eq!(call("control-receipt", &changed).0, 409);
        changed.as_object_mut().unwrap().remove("state");
        assert_eq!(call("control-receipt", &changed).0, 409);
        assert_eq!(call("stop", &json!({})).0, 202);
        assert_eq!(call("control-receipt", &binding).0, 409);
        binding["control_id"] = call("control", &binding).1["control"]["id"].clone();
        binding["action"] = json!("stop");
        binding["state"] = json!("stopped");
        assert_eq!(call("control-receipt", &binding).1["state"], "stopped");
    }

    #[test]
    fn canceled_approval_cannot_be_started() {
        let home = tempfile::tempdir().unwrap();
        let request = work_request_for("2099-01-01T00:00:00Z");
        let handoff = json!({"approval_digest":"a".repeat(64),"handoff_digest":"b".repeat(64),"effect_digest":"d".repeat(64)});
        assert_eq!(store_work_request(home.path(), &request).0, 202);
        assert_eq!(
            update_work(home.path(), "reviewed work", "approve", &handoff).0,
            200
        );
        assert_eq!(
            update_work(home.path(), "reviewed work", "cancel", &json!({})).1["state"],
            "canceled"
        );
        assert_eq!(
            update_work(home.path(), "reviewed work", "start", &handoff),
            (409, json!({"error":"work_state_conflict"}))
        );
    }

    #[test]
    fn expired_work_cannot_be_approved_or_started() {
        let home = tempfile::tempdir().unwrap();
        let request = work_request_for("2099-01-01T00:00:00Z");
        assert_eq!(store_work_request(home.path(), &request).0, 202);
        let mut approved = request;
        approved["work_id"] = json!("approved work");
        assert_eq!(store_work_request(home.path(), &approved).0, 202);
        let approval = json!({"approval_digest":"a".repeat(64),"effect_digest":"d".repeat(64)});
        assert_eq!(
            update_work(home.path(), "approved work", "approve", &approval).1["state"],
            "approved"
        );
        assert_eq!(
            update_work(home.path(), "approved work", "expire", &json!({})),
            (409, json!({"error":"work_not_expired"}))
        );
        let mut state = load(home.path());
        for work in &mut state.work {
            work.request.deadline_at = "2020-01-01T00:00:00Z".into();
        }
        save(home.path(), &state).unwrap();
        assert_eq!(
            update_work(home.path(), "reviewed work", "approve", &approval),
            (409, json!({"error":"work_expired"}))
        );
        assert_eq!(
            update_work(
                home.path(),
                "approved work",
                "start",
                &json!({"approval_digest":"a".repeat(64),"handoff_digest":"b".repeat(64)}),
            ),
            (409, json!({"error":"work_expired"}))
        );
        for work_id in ["reviewed work", "approved work"] {
            let (status, receipt) = update_work(home.path(), work_id, "expire", &json!({}));
            assert_eq!(status, 200);
            assert_eq!(receipt["state"], "expired");
        }
    }
}

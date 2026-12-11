use super::core::{gate, load, now, save};
use super::delivery::is_digest;
use super::*;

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
        handoff_digest: None,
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
                if !is_digest(approval) {
                    return (400, json!({"error":"validation_failed"}));
                }
                work.approval_digest = Some(approval.into());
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
                work.approval_digest = Some(approval.into());
                work.handoff_digest = Some(handoff.into());
                "running"
            }
            "pause" if work.state == "running" => "paused",
            "stop" if matches!(work.state.as_str(), "running" | "paused") => "stopped",
            "cancel"
                if matches!(
                    work.state.as_str(),
                    "awaiting_approval" | "approved" | "paused"
                ) =>
            {
                "canceled"
            }
            "expire"
                if matches!(
                    work.state.as_str(),
                    "awaiting_approval" | "approved" | "running" | "paused"
                ) =>
            {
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
                if work.handoff_digest.as_deref() != Some(handoff) || !is_digest(result) {
                    return (409, json!({"error":"work_handoff_conflict"}));
                }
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
    fn canceled_approval_cannot_be_started() {
        let home = tempfile::tempdir().unwrap();
        let request = work_request_for("2099-01-01T00:00:00Z");
        let handoff = json!({"approval_digest":"a".repeat(64),"handoff_digest":"b".repeat(64)});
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
        let approval = json!({"approval_digest":"a".repeat(64)});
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

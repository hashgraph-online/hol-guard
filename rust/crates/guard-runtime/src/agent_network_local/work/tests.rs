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
fn relayed_work_never_accepts_a_digest_as_execution_authority() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let mut request = work_request_for("2099-01-01T00:00:00Z");
    request["work_id"] = json!("peer-reserved");
    assert_eq!(store_work_request(home, &request).0, 400);
    let origin = serde_json::from_value(json!({
        "network_id":"network","sender_key_id":"peer","epoch":1,"package_id":"package",
        "scope_id":"scope","source_digest":"a".repeat(64),
    }))
    .unwrap();
    let mut state = load(home);
    state.work.push(incoming::pending(
        serde_json::from_value(request.clone()).unwrap(),
        Some(origin),
    ));
    save(home, &state).unwrap();
    assert_eq!(store_work_request(home, &request).0, 409);
    let legacy = tempfile::tempdir().unwrap();
    let mut older = load(legacy.path());
    older.work.push(incoming::pending(
        serde_json::from_value(request.clone()).unwrap(),
        None,
    ));
    save(legacy.path(), &older).unwrap();
    let (status, retry) = store_work_request(legacy.path(), &request);
    assert_eq!(status, 202);
    assert_eq!(retry["deduplicated"], true);
    let grant = json!({"approval_digest":"a".repeat(64),"effect_digest":"b".repeat(64)});
    assert_eq!(update_work(home, "peer-reserved", "approve", &grant).0, 409);
    assert_eq!(
        update_work(home, "peer-reserved", "cancel", &json!({})).0,
        200
    );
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

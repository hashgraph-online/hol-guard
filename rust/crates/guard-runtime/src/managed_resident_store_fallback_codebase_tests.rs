//! Bind foreign-resident isolated read compatibility to the original request.

use super::*;

#[test]
fn an_older_resident_can_use_the_isolated_codebase_report_without_writing() {
    const METHOD: &str = "read_workspace_assessment_codebase_report";
    let home = Home::new("codebase-report");
    let path = home.0.join("guard.db");
    let store = Connection::open(&path).unwrap();
    store
        .execute_batch(
            "pragma journal_mode=wal;
             create table workspace_assessment_state (
               codebase_key text, worktree_key text, private_root text,
               dirty_generation integer, last_completed_generation integer,
               last_scan_at_ms integer, paused integer, admitted_at_ms integer);
             create table workspace_assessment_ended_admissions (codebase_key text, worktree_key text);
             create table workspace_assessment_runs (codebase_key text, worktree_key text,
               run_id text, state text, created_at_ms integer);
             insert into workspace_assessment_state values
               ('codebase', 'worktree', '/example/project', 1, 0, null, 0, 1);",
        )
        .unwrap();
    let data_version = || {
        store
            .query_row("pragma data_version", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let previous_version = data_version();
    let mut request = home.request(METHOD);
    request["args"] = json!({"report_format":"json","checks_disabled":false});
    let sent: GuardStoreRequestV1 = serde_json::from_value(request.clone()).unwrap();
    let digest = crate::guard_store_op::request_digest(&sent).unwrap();
    let payload =
        serde_json::to_vec(&json!({"operation":"guard_store","request":request})).unwrap();
    let refusal = json!({
        "schema": "guard-store-result.v1",
        "request_id": sent.request_id,
        "request_sha256": digest,
        "status": "error",
        "code": "native_guard_store_invalid",
        "payload": {"message":"native_guard_store_method_unknown"},
        "outbox_generation": null,
    });
    let answer = answered(
        &payload,
        &serde_json::to_vec(&refusal).unwrap(),
        Instant::now() + Duration::from_millis(1500),
    )
    .unwrap();
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["request_id"], refusal["request_id"]);
    assert_eq!(answer["request_sha256"], refusal["request_sha256"]);
    assert_eq!(answer["outbox_generation"], Value::Null);
    assert_eq!(answer["payload"]["items"][0]["root"], "/example/project");
    assert_eq!(
        answer["payload"]["items"][0]["check_state"],
        "waiting to check"
    );
    assert_eq!(data_version(), previous_version);
}

#[test]
fn cloud_cli_status_uses_current_snapshot_for_an_older_resident() {
    use crate::guard_store_sync_state::fleet_posture_state::CLI_STATUS_METHOD;

    let home = Home::new("cloud-cli-status");
    let store = Connection::open(home.0.join("guard.db")).unwrap();
    store
        .execute(
            "insert into sync_state values ('sync_summary', ?, 'now')",
            [r#"{"synced_at":"then","unrelated":"never-project"}"#],
        )
        .unwrap();
    assert!(method_kind(CLI_STATUS_METHOD) == Some(Kind::Snapshot));
    let mut request = home.request(CLI_STATUS_METHOD);
    request["args"] = json!({"managed":false,"generated_at":"now"});
    let sent: GuardStoreRequestV1 = serde_json::from_value(request.clone()).unwrap();
    let digest = crate::guard_store_op::request_digest(&sent).unwrap();
    let payload = serde_json::to_vec(&json!({
        "operation":"guard_store", "request":request, "deadline_budget_ms":5000
    }))
    .unwrap();
    let mut unknown: Value = serde_json::from_slice(&unknown_method_reply()).unwrap();
    unknown["request_sha256"] = json!(digest);
    let refusal = serde_json::to_vec(&unknown).unwrap();
    let answer = answered(&payload, &refusal, soon()).unwrap();
    // The prior GuardStoreResult omits an absent generation, and explicit
    // null is equivalent. Both forms bind to this same canonical request.
    let mut absent_generation = unknown.clone();
    absent_generation
        .as_object_mut()
        .unwrap()
        .remove("outbox_generation");
    assert_eq!(
        answered(
            &payload,
            &serde_json::to_vec(&absent_generation).unwrap(),
            soon(),
        )
        .unwrap(),
        answer
    );
    // The original compatibility test helpers did not bind their synthetic
    // refusal. For this new method, such a reply must stay a refusal.
    assert!(answered(&payload, &unknown_method_reply(), soon()).is_none());
    for (field, value) in [
        ("request_id", json!("unrelated")),
        ("request_sha256", json!("sha256:wrong")),
        ("status", json!("ok")),
        ("code", json!("native_guard_store_busy")),
        (
            "payload",
            json!({"message":METHOD_UNKNOWN,"unexpected":true}),
        ),
        ("outbox_generation", json!(1)),
        ("unexpected", json!("extra field")),
    ] {
        let mut malformed = unknown.clone();
        malformed[field] = value;
        let reply = serde_json::to_vec(&malformed).unwrap();
        assert!(answered(&payload, &reply, soon()).is_none(), "{field}");
    }
    assert_eq!(answer["status"], "ok");
    assert_eq!(answer["request_sha256"], digest);
    assert_eq!(answer["outbox_generation"], Value::Null);
    assert_eq!(answer["payload"]["last_sync_at"], "then");
    assert_eq!(answer["payload"]["fleet_posture"]["reporting"], "full");
    assert!(!answer.to_string().contains("never-project"));
    assert_eq!(
        store
            .query_row("select count(*) from sync_state", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );

    // Nothing except the explicit unknown-method refusal permits a local read.
    let mut malformed = answer;
    malformed["payload"] = json!({"opted_out":false});
    let legacy_success = serde_json::to_vec(&malformed).unwrap();
    assert!(answered(&payload, &legacy_success, soon()).is_none());
    assert!(answered(&payload, &refusal, Instant::now()).is_none());
}

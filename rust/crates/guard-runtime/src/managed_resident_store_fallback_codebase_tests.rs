//! Bind the Codebases compatibility read to the original store request.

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

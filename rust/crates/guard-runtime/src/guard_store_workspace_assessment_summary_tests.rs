//! Real SQLite selection and bounded migration proof on synthetic rows.
use super::*;

fn fixture() -> Connection {
    let connection = Connection::open_in_memory().expect("memory");
    connection.execute_batch("
        create table workspace_assessment_runs (
          run_id text not null primary key, codebase_key text not null, worktree_key text not null,
          snapshot_digest text, kind text not null, trigger_kind text not null, state text not null,
          dirty_generation integer not null, coverage_json text not null, findings_json text not null,
          error_code text, created_at_ms integer not null, started_at_ms integer, finished_at_ms integer
        );
        create table sync_state (state_key text not null primary key, payload_json text not null, updated_at text not null);
    ").expect("schema");
    connection
}

fn insert(
    connection: &Connection,
    id: &str,
    worktree: &str,
    state: &str,
    at: i64,
    coverage: &str,
    findings: &str,
) {
    connection.execute(
        "insert into workspace_assessment_runs values (?1, 'c', ?2, 'snapshot', 'deterministic', 'manual', ?3, 1, ?4, ?5, null, ?6, ?6, ?6)",
        rusqlite::params![id, worktree, state, coverage, findings, at],
    ).expect("insert");
}

fn worktree(name: &str) -> Value {
    json!({"codebase_key":"c","worktree_key":name,"dirty_generation":2,"last_completed_generation":1,"paused":false,"stale":true})
}

fn args() -> Value {
    json!({"worktrees":[worktree("w2"),worktree("w1")],"hash_key":"01234567890123456789012345678901","now":"2026-12-24T12:00:00Z","max_bytes":131072})
}

fn summary(connection: &Connection, args: &Value) -> Value {
    summarize(
        connection,
        &Args(args.as_object().expect("object")),
        "/synthetic",
    )
    .expect("summary")
}

#[test]
fn selected_runs_and_order_match_original_build_and_never_read_unselected_findings() {
    let connection = fixture();
    insert(&connection, "older", "w1", "completed", 10, "{}", "[]");
    insert(
        &connection,
        "chosen",
        "w1",
        "partial",
        20,
        r#"{"status":"partial","reasons":["finding_cap"]}"#,
        r#"[{"finding_id":"x","source_kind":"agent_inventory","path":"/synthetic/private","carried_from_run_id":""},{"finding_id":"carried","carried_from_run_id":"old"}]"#,
    );
    insert(&connection, "newest", "w1", "failed", 30, "{}", "[]");
    insert(
        &connection,
        "elsewhere",
        "not-selected",
        "completed",
        40,
        "?",
        "?",
    );
    let expected_finding = json!({
        "finding_id":"x","source_kind":"agent_inventory","path":"/synthetic/private",
        "detector":null,"severity":null,"decision":null,"ecosystem":null,"package_name":null,
        "package_version":null,"fix_version":null,"validation_state":null,"lifecycle_state":null,
        "advisory_ids":null,"rule_ids":null
    });
    let old_args = json!({
        "worktrees": args()["worktrees"],
        "hash_key": args()["hash_key"], "now": args()["now"], "max_bytes": args()["max_bytes"], "delivery":null,
        "latest_runs":[null,{"state":"failed"}],
        "assessed_runs":[null,{
            "run_id":"chosen","kind":"deterministic","trigger_kind":"manual","state":"partial",
            "snapshot_digest":"snapshot","started_at_ms":20,"finished_at_ms":20,
            "coverage":{"status":"partial","reasons":["finding_cap"]},
            "findings":[expected_finding],"findings_truncated":false
        }]
    });
    let old = crate::workspace_assessment_sync::dispatch("workspace_assessment_build", &old_args)
        .expect("old");
    let result = summary(&connection, &args());
    assert_eq!(result, json!({"kind":"summary","answer":old}));
    assert_eq!(
        result["answer"]["payload"]["worktrees"][0]["status"],
        "pending"
    );
    assert_eq!(
        result["answer"]["payload"]["worktrees"][1]["status"],
        "failed"
    );
    assert_eq!(
        result["answer"]["payload"]["worktrees"][1]["findingsTruncated"],
        true
    );
    assert!(!result.to_string().contains("/synthetic/private"));
    let digest = old["digest"].as_str().expect("digest");
    connection
        .execute(
            "insert into sync_state values ('workspace_assessment_sync_delivery', ?1, 'stamp')",
            [json!({"digest":digest,"sent_at":args()["now"]}).to_string()],
        )
        .expect("delivery");
    assert_eq!(
        summary(&connection, &args()),
        json!({"kind":"summary","answer":{"payload":null}})
    );
}

#[test]
fn unsupported_stored_values_use_only_the_explicit_legacy_marker() {
    for (coverage, findings) in [
        (r#"{"same":1,"same":2}"#, "[]"),
        (r#"{"value":1.25}"#, "[]"),
        ("{}", r#"[{"finding_id":"\ud800"}]"#),
        ("{}", r#"[{"finding_id":NaN}]"#),
        ("not JSON", "[]"),
    ] {
        let connection = fixture();
        insert(&connection, "r", "w1", "completed", 20, coverage, findings);
        assert_eq!(summary(&connection, &args()), legacy());
    }
    let connection = fixture();
    insert(&connection, "r", "w1", "completed", 20, "{}", "[]");
    // Even though the old recent-run path uses just state, it still parsed coverage.
    insert(
        &connection,
        "latest",
        "w1",
        "failed",
        30,
        r#"{"value":1.5}"#,
        "[]",
    );
    assert_eq!(summary(&connection, &args()), legacy());
}

#[test]
fn python_ascii_share_boundary_and_one_past_cap_are_fixed() {
    let run = |items: Vec<Value>| {
        let row = json!({
            "run_id":"r","kind":"deterministic","trigger_kind":"manual","state":"completed",
            "snapshot_digest":"s","started_at_ms":1,"finished_at_ms":1,
            "coverage_json":"{}","findings_json":serde_json::to_string(&items).unwrap()
        });
        projected_run(row.as_object().unwrap()).unwrap()
    };
    // Actual CPython json.dumps length of the projected row with empty path
    // is 297; each supplementary Unicode code point is twelve ASCII bytes.
    let item = |path: String| json!({"finding_id":"x","source_kind":"agent_inventory","path":path});
    let within = run(vec![item("😀".repeat(5436))]);
    assert_eq!(within["findings"].as_array().unwrap().len(), 1);
    assert_eq!(within["findings_truncated"], false);
    let over = run(vec![item("😀".repeat(5437))]);
    assert!(over["findings"].as_array().unwrap().is_empty());
    assert_eq!(over["findings_truncated"], true);
    let many = run((0..103).map(|_| json!({"finding_id":"x"})).collect());
    assert_eq!(many["findings"].as_array().unwrap().len(), 101);
    assert_eq!(many["findings_truncated"], false);
}

#[test]
fn summary_is_read_only_and_never_isolated_from_an_unknown_resident() {
    assert!(
        crate::guard_store_op_kind::method_kind(METHOD)
            == Some(crate::guard_store_op_kind::Kind::Read)
    );
    assert!(!crate::guard_store_op_kind::answerable_in_isolation(METHOD));
}

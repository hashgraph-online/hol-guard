use super::{call, finished_run, proposal, state_of, store};
use rusqlite::Connection;
use serde_json::{json, Value};

fn verify(connection: &Connection) -> Value {
    connection.execute_batch("BEGIN IMMEDIATE").expect("begin");
    let result = call(
        connection,
        "verify_workspace_fix_proposals",
        json!({"codebase_key": "c", "worktree_key": "w", "now_ms": 40}),
    )
    .expect("verification");
    connection.execute_batch("COMMIT").expect("commit");
    result
}

fn assessed(connection: &Connection, id: &str, finished: i64, coverage: Value, findings: Value) {
    finished_run(connection, id, finished);
    connection
        .execute(
            "update workspace_assessment_runs set coverage_json = ?1, findings_json = ?2, \
             started_at_ms = 10 where run_id = ?3",
            rusqlite::params![coverage.to_string(), findings.to_string(), id],
        )
        .expect("assessment");
}

fn complete() -> Value {
    json!({"detectors": {"supply_chain": "complete"}, "reasons": ["detector_not_run:secrets"]})
}

#[test]
fn native_verification_is_scoped_and_uses_the_newest_fully_assessed_run() {
    let connection = store();
    proposal(&connection, "fixed", "applied", 1, "");
    proposal(&connection, "still", "still_present", 1, "");
    proposal(&connection, "future", "applied", 20, "");
    proposal(&connection, "prepared", "prepared", 1, "");
    proposal(&connection, "other", "applied", 1, "");
    connection
        .execute(
            "update workspace_fix_proposals set worktree_key = 'other' where proposal_id = 'other'",
            [],
        )
        .expect("other worktree");
    connection
        .execute(
            "update workspace_fix_proposals set package_name = 'other-pkg' where proposal_id = 'still'",
            [],
        )
        .expect("other package");
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(state_of(&connection, "fixed").0, "applied");

    // A partial supply-chain run cannot prove the finding is gone.
    assessed(
        &connection,
        "partial",
        15,
        json!({"detectors":{"supply_chain":"incomplete"},"reasons":[]}),
        json!([]),
    );
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(state_of(&connection, "fixed").0, "applied");

    assessed(&connection, "older", 20, complete(), json!([]));
    // At the same completion millisecond the newest rowid decides, not its
    // lexical id. The still-present proposal keeps its exact advisory match.
    assessed(
        &connection,
        "newer",
        20,
        complete(),
        json!([{
            "ecosystem": "npm", "package_name": "other-pkg",
            "package_version": "1.0.0", "advisory_ids": ["GHSA-1"]
        }]),
    );
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(
        state_of(&connection, "fixed"),
        ("verified_fixed".to_owned(), Some("newer".to_owned()))
    );
    assert_eq!(
        state_of(&connection, "still"),
        ("still_present".to_owned(), Some("newer".to_owned()))
    );
    assert_eq!(
        state_of(&connection, "future"),
        ("applied".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "prepared"),
        ("prepared".to_owned(), None)
    );
    assert_eq!(state_of(&connection, "other"), ("applied".to_owned(), None));
    assert_eq!(verify(&connection), Value::Bool(true));
}

#[test]
fn an_oversized_native_verification_refuses_before_mutating_any_row() {
    let connection = store();
    for index in 0..4097 {
        proposal(&connection, &format!("p{index:05}"), "applied", 1, "");
    }
    assessed(&connection, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "p00000"),
        ("applied".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "p04096"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn expensive_verification_defers_without_partial_settlement() {
    let connection = store();
    for index in 0..600 {
        proposal(&connection, &format!("p{index:05}"), "applied", 1, "");
    }
    let findings = vec![json!({"ecosystem":"npm","package_name":"unrelated"}); 500];
    assessed(&connection, "newer", 20, complete(), Value::Array(findings));
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "p00000"),
        ("applied".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "p00599"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn a_malformed_full_run_row_never_settles_a_proposal() {
    let connection = store();
    proposal(&connection, "pending", "applied", 1, "");
    assessed(&connection, "newer", 20, complete(), json!([]));
    // SQLite INTEGER affinity can still store a fractional REAL. The prior
    // Python row decoder refuses the full row before reading the verdict.
    connection
        .execute(
            "update workspace_assessment_runs set dirty_generation = 0.5",
            [],
        )
        .expect("malformed generation");
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "pending"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn nested_id_comparisons_are_bounded_before_any_settlement() {
    let connection = store();
    let proposal_ids: Vec<_> = (0..50).map(|i| format!("old-{i:02}")).collect();
    let finding_ids: Vec<_> = (0..50).map(|i| format!("new-{i:02}")).collect();
    for index in 0..100 {
        proposal(&connection, &format!("p{index:05}"), "applied", 1, "");
    }
    connection
        .execute(
            "update workspace_fix_proposals set advisory_ids_json = ?1",
            [json!(proposal_ids).to_string()],
        )
        .expect("proposal id lists");
    let findings = vec![
        json!({
            "ecosystem":"npm", "package_name":"left-pad", "package_version":"1.3.0",
            "advisory_ids":finding_ids,
        });
        100
    ];
    assessed(&connection, "newer", 20, complete(), Value::Array(findings));
    // 10,000 row pairs are below the old pair cap, but 25 million ID
    // comparisons are not safe while a writer blocks the store.
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "p00000"),
        ("applied".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "p00099"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn native_writer_uses_limited_scope_indexes_without_a_sort() {
    let connection = store();
    for (query, index, params) in [
        (
            super::super::verify::NEWEST_SQL,
            "workspace_assessment_verify_newest",
            vec![Value::from("c"), Value::from("w")],
        ),
        (
            super::super::verify::PROPOSAL_SCOPE_SQL,
            "workspace_fix_proposals_verify_eligible",
            vec![Value::from("c"), Value::from("w"), Value::from(4097)],
        ),
        (
            super::super::verify::PROPOSALS_SQL,
            "workspace_fix_proposals_verify_eligible",
            vec![Value::from("c"), Value::from("w"), Value::from(4097)],
        ),
    ] {
        let sql = format!("explain query plan {query}");
        let mut plan = Vec::new();
        crate::guard_store_db::query_each(&connection, &sql, &params, |row| {
            plan.push(row["detail"].as_str().expect("query plan").to_owned());
            Ok(true)
        })
        .expect("query plan rows");
        assert!(
            plan.iter().any(|entry| entry.contains("SEARCH")
                && entry.contains(index)
                && entry.contains("codebase_key=? AND worktree_key=?")),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|entry| entry.contains("TEMP B-TREE")),
            "{plan:?}"
        );
    }
}

#[test]
fn a_long_noneligible_history_does_not_prevent_verification() {
    let connection = store();
    for index in 0..4097 {
        proposal(
            &connection,
            &format!("history{index:05}"),
            if index % 2 == 0 {
                "verified_fixed"
            } else {
                "rejected"
            },
            1,
            "",
        );
    }
    proposal(&connection, "eligible", "applied", 1, "");
    assessed(&connection, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(
        state_of(&connection, "eligible"),
        ("verified_fixed".to_owned(), Some("newer".to_owned()))
    );
    assert_eq!(
        state_of(&connection, "history00000"),
        ("verified_fixed".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "history00001"),
        ("rejected".to_owned(), None)
    );
}

#[test]
fn a_missing_or_wrong_scope_index_defers_without_mutation() {
    let connection = store();
    proposal(&connection, "eligible", "applied", 1, "");
    assessed(&connection, "newer", 20, complete(), json!([]));
    connection
        .execute_batch("drop index workspace_fix_proposals_verify_eligible")
        .expect("drop");
    assert_eq!(verify(&connection), Value::Bool(false));
    connection
        .execute_batch(
            "create index workspace_fix_proposals_verify_eligible on workspace_fix_proposals (codebase_key, worktree_key, proposal_id) where state in ('applied', 'still_present', 'rejected')",
        )
        .expect("wrong index");
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "eligible"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn a_long_assessed_run_history_still_selects_the_newest_tie() {
    let connection = store();
    proposal(&connection, "pending", "applied", 1, "");
    for index in 0..4097 {
        finished_run(&connection, &format!("r{index:05}"), 20);
    }
    assessed(&connection, "a-newest", 20, complete(), json!([]));
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(
        state_of(&connection, "pending"),
        ("verified_fixed".to_owned(), Some("a-newest".to_owned()))
    );
}

#[test]
fn excluded_proposal_fields_are_not_decoded_by_the_bounded_writer() {
    let connection = store();
    proposal(&connection, "prepared", "prepared", 1, "");
    proposal(&connection, "pending", "applied", 1, "");
    connection
        .execute(
            "update workspace_fix_proposals set advisory_ids_json = x'ff'
                  where proposal_id = 'prepared'",
            [],
        )
        .expect("malformed excluded row");
    assessed(&connection, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&connection), Value::Bool(true));
    assert_eq!(
        state_of(&connection, "prepared"),
        ("prepared".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "pending"),
        ("verified_fixed".to_owned(), Some("newer".to_owned()))
    );
}

#[test]
fn frame_limit_defers_large_eligible_rows_before_settlement() {
    let connection = store();
    // Fewer than MAX_ROWS and no findings to compare. Only the canonical
    // row-byte budget can stop this proposal set. The SQL query streams
    // eligible rows without a temporary B-tree and never projects all of
    // them before the bound.
    let ids = vec!["x".repeat(1000); 16];
    let encoded = json!(ids).to_string();
    for index in 0..300 {
        proposal(&connection, &format!("p{index:05}"), "applied", 1, "");
    }
    connection
        .execute(
            "update workspace_fix_proposals set advisory_ids_json = ?1, rule_ids_json = ?1",
            [encoded],
        )
        .expect("large synthetic ID fields");
    assessed(&connection, "newer", 20, complete(), json!([]));
    assert_eq!(verify(&connection), Value::Bool(false));
    assert_eq!(
        state_of(&connection, "p00000"),
        ("applied".to_owned(), None)
    );
    assert_eq!(
        state_of(&connection, "p00299"),
        ("applied".to_owned(), None)
    );
}

#[test]
fn no_work_preflight_is_read_only_even_with_a_writer() {
    let temporary = tempfile::tempdir().expect("temporary store");
    let path = temporary.path().join("guard.db");
    let writer = Connection::open(&path).expect("writer");
    writer.execute_batch(super::SCHEMA).expect("schema");
    writer
        .execute_batch("PRAGMA journal_mode=WAL")
        .expect("wal");
    writer
        .execute_batch(
            "create table guard_review_outbox_events (
        stream_sequence integer primary key, payload_json text, payload_hash text,
        oauth_source text, oauth_subject_hash text, workspace_id text,
        machine_id text, machine_installation_id text);
        insert into guard_review_outbox_events (stream_sequence, payload_json, payload_hash)
        values (1, '{}', '');",
        )
        .expect("unfinalized outbox");
    let pending = |worktree: &str| {
        let request: guard_contracts::GuardStoreRequestV1 = serde_json::from_value(json!({
            "schema": guard_contracts::GUARD_STORE_REQUEST_SCHEMA,
            "request_id": "preflight",
            "store_path": path.to_str().expect("store path"),
            "guard_home": temporary.path().to_str().expect("home path"),
            "method": "workspace_fix_verification_pending",
            "source": "default", "busy_timeout_ms": 100,
            "args": {"codebase_key": "c", "worktree_key": worktree},
        }))
        .expect("preflight request");
        // Exercise the same transaction selection and finalization as a resident.
        let (payload, generation) = crate::guard_store_op::evaluate(&request).expect("preflight");
        assert_eq!(generation, None);
        payload
    };
    writer
        .execute_batch("BEGIN IMMEDIATE")
        .expect("writer lock");
    assert_eq!(pending("w"), Value::Bool(false));
    writer.execute_batch("COMMIT").expect("unlock");
    assert_eq!(pending("w"), Value::Bool(false));
    let hash: String = writer
        .query_row(
            "select payload_hash from guard_review_outbox_events where stream_sequence = 1",
            [],
            |row| row.get(0),
        )
        .expect("outbox hash");
    assert!(hash.is_empty(), "preflight changed outbox");
    proposal(&writer, "p", "prepared", 1, "");
    assessed(&writer, "newer", 20, complete(), json!([]));
    assert_eq!(pending("w"), Value::Bool(false));
    proposal(&writer, "q", "applied", 1, "");
    assert_eq!(pending("w"), Value::Bool(true));
    assert_eq!(pending("other"), Value::Bool(false));
    writer
        .execute_batch("drop index workspace_assessment_verify_newest")
        .expect("older recovered schema");
    assert_eq!(
        pending("w"),
        Value::from("workspace_fix_verification_schema_missing")
    );
    assert_eq!(pending("other"), Value::Bool(false));
    assert_eq!(state_of(&writer, "q"), ("applied".to_owned(), None));
    let hash: String = writer
        .query_row(
            "select payload_hash from guard_review_outbox_events where stream_sequence=1",
            [],
            |row| row.get(0),
        )
        .expect("outbox hash");
    assert!(hash.is_empty(), "schema-missing probe changed outbox");
    writer
        .execute_batch(
            "drop index workspace_fix_proposals_verify_eligible;
             create index WORKSPACE_FIX_PROPOSALS_VERIFY_ELIGIBLE on workspace_fix_proposals (proposal_id)",
        )
        .expect("conflicting index");
    assert_eq!(pending("w"), Value::Bool(true));
}

#[test]
fn historical_runner_envelope_rejects_nested_depth_and_collection_width() {
    let connection = store();
    proposal(&connection, "pending", "applied", 1, "");
    let nested = (0..35).fold(Value::Null, |value, _| json!([value]));
    for invalid_extra in [nested, json!(vec![Value::Null; 4097])] {
        assessed(&connection, "newer", 20, complete(), json!([]));
        let findings = json!([{"ecosystem":"npm","package_name":"other","extra":invalid_extra}]);
        connection
            .execute(
                "update workspace_assessment_runs set findings_json = ?1",
                [findings.to_string()],
            )
            .expect("stored historical representation");
        assert_eq!(verify(&connection), Value::Bool(false));
        assert_eq!(
            state_of(&connection, "pending"),
            ("applied".to_owned(), None)
        );
        connection
            .execute("delete from workspace_assessment_runs", [])
            .expect("reset");
    }
}

#[path = "guard_store_workspace_fix_verify_budget_tests.rs"]
mod budget;
#[path = "guard_store_workspace_fix_verify_busy_tests.rs"]
mod busy;

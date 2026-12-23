//! Read-side component proof against actual SQLite rows and existing Rust HMAC owner.

use super::*;
use crate::guard_store_cmd_vectors_tests::{insert_rows, temp_home};
use crate::guard_store_op_kind::{method_kind, Kind};
use crate::guard_store_policy_upsert::tests::{key, key_id, signed_rows, SCHEMA};

fn state(mode: &str, generation: Value) -> Value {
    json!({"mode": mode, "enforcement": "enforce", "generation": generation, "key_id": key_id()})
}

fn save_state(connection: &Connection, state: &Value) {
    connection
        .execute(
            "insert or replace into sync_state(state_key,payload_json) values ('policy_integrity', ?)",
            [state.to_string()],
        )
        .unwrap();
}

fn seed(connection: &Connection) {
    connection.execute_batch(SCHEMA).unwrap();
    connection
        .execute_batch(
            "create table sync_state (state_key text primary key, payload_json text not null)",
        )
        .unwrap();
    let mut rows = signed_rows(); // exact Python-recorded generation-3 rows
    rows[1]["reason"] = json!("tampered");
    insert_rows(connection, "policy_decisions", &json!(rows));
    connection.execute_batch("
        insert into policy_decisions(decision_id,harness,scope,artifact_id,action,source,updated_at,policy_document_id)
        values (3,'codex','artifact','remote','allow','policy-bundle','2026-10-15T12:10:00Z','document'),
               (4,'codex','artifact','missing','allow','local','2026-10-15T12:09:00Z',null),
               (5,'claude-code','artifact','other','allow','cloud-sync','2026-10-15T12:08:00Z',null),
               (7,'codex','artifact','durable-gate','allow','approval-gate','2026-10-15T12:06:00Z',null);
        insert into policy_decisions(decision_id,harness,scope,artifact_id,action,source,updated_at,expires_at)
        values (6,'codex','artifact','temporary-gate','allow','approval-gate','2026-10-15T12:07:00Z','2099-01-01T00:00:00Z'),
               (8,'codex','artifact','expired-local','allow','local','2026-10-15T12:05:00Z','2000-01-01T00:00:00Z');
    ").unwrap();
    save_state(connection, &state("protected", json!(3)));
}

fn plan_args(connection: &Connection, selection: &Value) -> Value {
    let mut args = selection.clone();
    let planned = plan(connection, &Args(selection.as_object().unwrap())).unwrap();
    args["snapshot_sha256"] = planned["snapshot_sha256"].clone();
    args
}

fn evidence_args(mut args: Value, state: &Value, material: bool) -> Value {
    args["integrity_state"] = state.clone();
    if material {
        args["integrity_key_b64"] = json!(Base64UrlUnpadded::encode_string(&key()));
        args["integrity_key_id"] = json!(key_id());
    }
    args
}

fn run(connection: &Connection, args: &Value) -> StoreResult<Value> {
    project(connection, &Args(args.as_object().unwrap()))
}

fn row(rows: &Value, id: i64) -> &Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["decision_id"] == id)
        .unwrap()
}

fn stale(error: StoreError) {
    assert_eq!(
        error.message(),
        "native_guard_store_policy_projection_stale"
    );
}

#[test]
fn explicit_feature_and_both_methods_are_snapshot_only() {
    assert!(crate::resident_op_features::RESIDENT_OP_FEATURES.contains(&FEATURE));
    for method in [PLAN_METHOD, PROJECT_METHOD] {
        assert!(matches!(method_kind(method), Some(Kind::Snapshot)));
    }
}

#[test]
fn exact_list_get_projection_and_generation_diagnostics() {
    let mut connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    let tx = connection.transaction().unwrap();
    let current = state("protected", json!(3));
    let selection = json!({"selection": "list"});
    let args = evidence_args(plan_args(&tx, &selection), &current, true);
    let reply = run(&tx, &args).unwrap();
    assert_eq!(reply["snapshot_sha256"], args["snapshot_sha256"]);
    assert_eq!(reply["contexts_available"], false); // deliberate missing secondary tables
    let rows = &reply["rows"];
    assert_eq!(
        rows.as_array()
            .unwrap()
            .iter()
            .map(|row| row["decision_id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![3, 4, 5, 7, 8, 2, 1]
    );
    assert_eq!(row(rows, 1)["integrity_status"], "valid");
    assert_eq!(row(rows, 2)["integrity_status"], "tampered");
    assert_eq!(row(rows, 4)["integrity_status"], "missing_integrity");
    assert_eq!(row(rows, 7)["integrity_status"], "missing_integrity");
    assert_eq!(row(rows, 3)["policy_document_id"], "document");
    assert!(row(rows, 3).get("integrity_status").is_none());
    assert!(row(rows, 5).get("integrity_mode").is_none());
    for projected in rows.as_array().unwrap() {
        for absent in [
            "payload_hash",
            "payload_mac",
            "fresh_local_approval",
            "durable_exact_approval",
        ] {
            assert!(projected.get(absent).is_none());
        }
    }
    let get = json!({"selection": "get", "decision_id": 3});
    let reply = run(&tx, &evidence_args(plan_args(&tx, &get), &current, true)).unwrap();
    assert_eq!(reply["rows"].as_array().unwrap().len(), 1);
    assert!(reply["rows"][0].get("policy_document_id").is_none());
    for id in [6, 99] {
        let selection = json!({"selection": "get", "decision_id": id});
        assert_eq!(
            plan(&tx, &Args(selection.as_object().unwrap())).unwrap()["needs_integrity"],
            true
        );
        let reply = run(
            &tx,
            &evidence_args(plan_args(&tx, &selection), &current, true),
        )
        .unwrap();
        assert_eq!(reply["rows"], json!([]));
    }
    let remote = json!({"selection": "list", "harness": "claude-code"});
    assert_eq!(
        plan(&tx, &Args(remote.as_object().unwrap())).unwrap()["needs_integrity"],
        false
    );
    let reply = run(&tx, &plan_args(&tx, &remote)).unwrap();
    assert_eq!(reply["rows"].as_array().unwrap().len(), 1);
    assert_ne!(reply["rows"][0]["integrity_status"], "valid");
    assert!(run(&tx, &evidence_args(plan_args(&tx, &remote), &current, true)).is_err());
    let get = json!({"selection": "get", "decision_id": 1});
    let args = evidence_args(plan_args(&tx, &get), &current, false);
    assert_eq!(
        run(&tx, &args).unwrap()["rows"][0]["integrity_status"],
        "unknown_key"
    );
    for (mode, generation, status) in [
        ("protected", json!(4), "rollback_detected"),
        ("protected", Value::Null, "valid"),
        ("degraded", json!(3), "degraded_mode"),
    ] {
        let current = state(mode, generation);
        save_state(&tx, &current);
        let args = evidence_args(plan_args(&tx, &get), &current, true);
        assert_eq!(
            run(&tx, &args).unwrap()["rows"][0]["integrity_status"],
            status
        );
    }
}

#[test]
fn stale_rows_or_state_and_malformed_evidence_do_not_project() {
    let connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    let current = state("protected", json!(3));
    let selection = json!({"selection": "get", "decision_id": 1});
    let args = evidence_args(plan_args(&connection, &selection), &current, true);
    connection
        .execute(
            "update policy_decisions set reason='changed' where decision_id=1",
            [],
        )
        .unwrap();
    stale(run(&connection, &args).unwrap_err());
    let args = evidence_args(plan_args(&connection, &selection), &current, true);
    save_state(&connection, &state("protected", json!(4)));
    stale(run(&connection, &args).unwrap_err());
    // Even a fresh row snapshot cannot re-use the old host's integrity state.
    stale(
        run(
            &connection,
            &evidence_args(plan_args(&connection, &selection), &current, true),
        )
        .unwrap_err(),
    );
    let newer = state("protected", json!(4));
    let mut bad = evidence_args(plan_args(&connection, &selection), &newer, true);
    bad["integrity_key_id"] = json!("different");
    stale(run(&connection, &bad).unwrap_err());
    bad["integrity_key_id"] = json!(key_id());
    bad["integrity_key_b64"] = json!("!");
    assert!(run(&connection, &bad).is_err());
    let mut wrong_selection = evidence_args(plan_args(&connection, &selection), &newer, true);
    wrong_selection["decision_id"] = json!(2);
    stale(run(&connection, &wrong_selection).unwrap_err());
    connection.execute("delete from sync_state", []).unwrap();
    stale(
        run(
            &connection,
            &evidence_args(plan_args(&connection, &selection), &newer, true),
        )
        .unwrap_err(),
    );
}

#[test]
fn successful_context_uses_existing_native_source_owner() {
    let connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    let vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/policy_source_context_vectors.json"
    ))
    .unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
    let scenario = &vectors["scenarios"][0];
    for (table, rows) in scenario["seed"].as_object().unwrap() {
        insert_rows(&connection, table, rows);
    }
    let mut source = scenario["items"][1].as_object().unwrap().clone();
    source.extend(
        json!({
            "decision_id": 9,
            "scope": "artifact",
            "action": "allow",
            "source": "policy-bundle",
            "updated_at": "2026-06-15T04:08:10Z"
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    insert_rows(&connection, "policy_decisions", &json!([source]));
    let selection = json!({"selection": "get", "decision_id": 9});
    let current = state("protected", json!(3));
    let reply = run(
        &connection,
        &evidence_args(plan_args(&connection, &selection), &current, true),
    )
    .unwrap();
    assert_eq!(reply["contexts_available"], true);
    assert_eq!(reply["rows"][0]["remembered_command"], "rg TODO");
    assert_eq!(reply["rows"][0]["source_receipt_id"], "receipt-2");
    assert!(reply["rows"][0].get("integrity_status").is_none());
}

#[test]
fn wal_writer_after_read_cannot_mix_generations() {
    let home = temp_home("policy-projection-snapshot");
    {
        let path = home.join("guard.db");
        let mut reader = Connection::open(&path).unwrap();
        reader.pragma_update(None, "journal_mode", "WAL").unwrap();
        seed(&reader);
        let writer = Connection::open(&path).unwrap();
        let tx = reader.transaction().unwrap();
        let selection = json!({"selection": "get", "decision_id": 1});
        let current = state("protected", json!(3));
        let args = evidence_args(plan_args(&tx, &selection), &current, true);
        writer
            .execute(
                "update policy_decisions set reason='changed' where decision_id=1",
                [],
            )
            .unwrap();
        let before = run(&tx, &args).unwrap();
        assert_eq!(before["rows"][0]["reason"], "approved");
        assert_eq!(before["rows"][0]["integrity_status"], "valid");
        tx.commit().unwrap();
        stale(run(&reader, &args).unwrap_err());
        let after = run(
            &reader,
            &evidence_args(plan_args(&reader, &selection), &current, true),
        )
        .unwrap();
        assert_eq!(after["rows"][0]["reason"], "changed");
        assert_eq!(after["rows"][0]["integrity_status"], "tampered");
    }
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn native_projection_rejects_a_list_beyond_the_admission_row_limit() {
    let connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    connection
        .execute_batch(
            "with recursive n(i) as (select 1 union all select i + 1 from n where i < 1025)
             insert into policy_decisions(harness,scope,artifact_id,action,source,updated_at)
             select 'codex','artifact','synthetic-' || i,'allow','policy-bundle','2026-10-15' from n",
        )
        .unwrap();
    let selection = json!({"selection": "list"});
    assert!(plan(&connection, &Args(selection.as_object().unwrap())).is_err());
}

#[test]
fn context_growth_after_plan_omits_only_optional_context() {
    let mut connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    let vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/policy_source_context_vectors.json"
    ))
    .unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
    let selection = json!({"selection": "get", "decision_id": 1});
    let current = state("protected", json!(3));
    let args = evidence_args(plan_args(&connection, &selection), &current, true);
    connection
        .execute(
        "insert into runtime_receipts(receipt_id,harness,artifact_id,artifact_hash,policy_decision,changed_capabilities_json,provenance_summary,timestamp,scanner_evidence_json)
         values ('growing','codex','codex:project:tool-1','hash','allow','[]','','2026-12-22',?)",
        ["x".repeat(500_000)],
        )
        .unwrap();
    let tx = connection.transaction().unwrap();
    // Primary rows and marker are unchanged; only secondary context grew.
    let reply = run(&tx, &args).unwrap();
    assert_eq!(reply["snapshot_sha256"], args["snapshot_sha256"]);
    assert_eq!(reply["contexts_available"], false);
    assert_eq!(reply["rows"][0]["decision_id"], 1);
    assert_eq!(reply["rows"][0]["integrity_status"], "valid");
    for key in CONTEXT_KEYS {
        assert!(reply["rows"][0].get(key).is_none());
    }
    tx.commit().unwrap();

    // Separately force the actual context row-count cap, not just width.
    connection
        .execute("delete from runtime_receipts", [])
        .unwrap();
    connection
        .execute_batch(
        "with recursive n(i) as (select 1 union all select i+1 from n where i < 4097)
         insert into runtime_receipts(receipt_id,harness,artifact_id,artifact_hash,policy_decision,changed_capabilities_json,provenance_summary,timestamp)
         select 'receipt-' || i,'codex','codex:project:tool-1','hash','allow','[]','','2026-12-22' from n",
        )
        .unwrap();
    let tx = connection.transaction().unwrap();
    let reply = run(&tx, &args).unwrap();
    assert_eq!(reply["contexts_available"], false);
    assert_eq!(reply["rows"][0]["integrity_status"], "valid");
    for key in CONTEXT_KEYS {
        assert!(reply["rows"][0].get(key).is_none());
    }
}

#[test]
fn primary_growth_after_plan_still_refuses_projection() {
    let connection = Connection::open_in_memory().unwrap();
    seed(&connection);
    let current = state("protected", json!(3));
    let selection = json!({"selection": "get", "decision_id": 1});
    let args = evidence_args(plan_args(&connection, &selection), &current, true);
    connection
        .execute(
            "update policy_decisions set reason = ? where decision_id = 1",
            ["x".repeat(500_000)],
        )
        .unwrap();
    assert_eq!(
        run(&connection, &args).unwrap_err().message(),
        INVALID.message()
    );
}

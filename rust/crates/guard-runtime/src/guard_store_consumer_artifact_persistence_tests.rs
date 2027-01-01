use std::path::Path;

use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::guard_store_cmd_vectors_tests::temp_home;
use crate::guard_store_db::query_all;
use crate::guard_store_op::evaluate_guard_store_request;
use crate::guard_store_tool_call_evidence_tests::{build_database, count, vectors};

const TABLES: &[&str] = &[
    "artifact_inventory",
    "artifact_capabilities",
    "artifact_diffs",
    "provenance_cache",
    "artifact_snapshots",
    "artifact_hashes",
];

fn request_args(inventory_vectors: &Value, advance: bool) -> Map<String, Value> {
    let mut inv = inventory_vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|scenario| scenario["steps"].as_array().unwrap())
        .find(|step| step["method"] == "record_inventory_artifact")
        .unwrap()["wire_args"]
        .clone();
    inv["changed"] = json!(true);
    inv["approved"] = json!(advance);
    inv["policy_action"] = json!(if advance { "allow" } else { "block" });
    let snapshot = json!({"artifact_hash": inv["artifact_hash"], "name": "synthetic"});
    json!({
        "inventory": inv,
        "capability_json": "{\"network_hosts\":[]}",
        "provenance_json": "{\"source\":\"fixture\"}",
        "diff": {"changed_fields_json": "[\"publisher\"]", "previous_hash": "prior"},
        "snapshot_json": if advance { json!(snapshot.to_string()) } else { Value::Null },
    })
    .as_object()
    .unwrap()
    .clone()
}

fn run_method(home: &Path, method: &str, args: Map<String, Value>) -> Value {
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "consumer-artifact".into(),
        store_path: home.join("guard.db").to_string_lossy().into_owned(),
        guard_home: home.to_string_lossy().into_owned(),
        method: method.into(),
        source: "guard".into(),
        busy_timeout_ms: 5000,
        args,
    };
    serde_json::from_slice(&evaluate_guard_store_request(&request).unwrap()).unwrap()
}

fn run(home: &Path, args: Map<String, Value>) -> Value {
    run_method(home, "record_consumer_artifact_persistence", args)
}

fn legacy(home: &Path, request: &Map<String, Value>) {
    let inv = request["inventory"].as_object().unwrap();
    let common = json!({
        "artifact_id": inv["artifact_id"],
        "harness": inv["harness"],
        "now": inv["now"],
    });
    let common = common.as_object().unwrap();
    let checked = |method: &str, args: Map<String, Value>| {
        let result = run_method(home, method, args);
        assert_eq!(result["status"], "ok", "{method}: {result}");
    };
    checked("record_inventory_artifact", inv.clone());
    let mut capability = common.clone();
    capability.insert("capability_json".into(), request["capability_json"].clone());
    checked("save_artifact_capability", capability);
    if !request["provenance_json"].is_null() {
        checked(
            "upsert_provenance_cache",
            json!({
                "artifact_hash": inv["artifact_hash"],
                "payload_json": request["provenance_json"],
                "now": inv["now"],
            })
            .as_object()
            .unwrap()
            .clone(),
        );
    }
    if !request["diff"].is_null() {
        let mut diff = common.clone();
        diff.insert(
            "changed_fields_json".into(),
            request["diff"]["changed_fields_json"].clone(),
        );
        diff.insert(
            "previous_hash".into(),
            request["diff"]["previous_hash"].clone(),
        );
        diff.insert("current_hash".into(), inv["artifact_hash"].clone());
        checked("record_artifact_diff", diff);
    }
    if !request["snapshot_json"].is_null() {
        let mut snapshot = common.clone();
        snapshot.insert("snapshot_json".into(), request["snapshot_json"].clone());
        snapshot.insert("artifact_hash".into(), inv["artifact_hash"].clone());
        checked("save_artifact_snapshot", snapshot);
    }
}

#[test]
fn approved_and_denied_artifact_rows_match_sequential_store_writes() {
    let (receipt, inventory) = vectors();
    let native = temp_home("consumer-artifact-persistence");
    let old = temp_home("consumer-artifact-sequential");
    for home in [&native, &old] {
        build_database(&home.join("guard.db"), &receipt, &inventory);
    }
    for advance in [true, false] {
        let mut args = request_args(&inventory, advance);
        if !advance {
            args.get_mut("inventory").unwrap()["artifact_hash"] = json!("changed-content");
        }
        legacy(&old, &args);
        let reply = run(&native, args);
        assert_eq!(reply["status"], "ok", "{reply}");
        let a = Connection::open(native.join("guard.db")).unwrap();
        let b = Connection::open(old.join("guard.db")).unwrap();
        for table in TABLES {
            let sql = format!("select * from {table} order by rowid");
            assert_eq!(
                query_all(&a, &sql, &[]).unwrap(),
                query_all(&b, &sql, &[]).unwrap(),
                "{table}"
            );
        }
        assert_eq!(count(&native, "artifact_snapshots"), 1);
    }
    for home in [native, old] {
        let _ = std::fs::remove_dir_all(home);
    }
}

#[test]
fn failure_during_diff_write_rolls_back_prior_writes() {
    let (receipt, inventory) = vectors();
    let home = temp_home("consumer-artifact-persistence-rollback");
    build_database(&home.join("guard.db"), &receipt, &inventory);
    Connection::open(home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "create trigger reject_diff before insert on artifact_diffs begin select raise(abort,'synthetic rollback'); end;",
        )
        .unwrap();
    let reply = run(&home, request_args(&inventory, true));
    assert_eq!(reply["status"], "error", "{reply}");
    for table in TABLES {
        assert_eq!(count(&home, table), 0, "{table}");
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn unapproved_snapshot_is_only_for_disabled_codex_skill_inventory() {
    let (receipt, inventory) = vectors();
    let home = temp_home("consumer-artifact-inventory-only");
    build_database(&home.join("guard.db"), &receipt, &inventory);
    let mut args = request_args(&inventory, false);
    let inv = args.get_mut("inventory").unwrap();
    inv["harness"] = json!("codex");
    inv["artifact_type"] = json!("skill");
    inv["policy_action"] = json!("allow");
    let hash = inv["artifact_hash"].clone();
    args.insert("provenance_json".into(), Value::Null);
    args.insert(
        "snapshot_json".into(),
        json!(json!({"artifact_hash": hash, "metadata": {"enabled": true}}).to_string()),
    );
    assert_eq!(run(&home, args.clone())["status"], "error");
    assert_eq!(count(&home, "artifact_snapshots"), 0);
    args.insert(
        "snapshot_json".into(),
        json!(json!({"artifact_hash": hash, "metadata": {"enabled": false}}).to_string()),
    );
    assert_eq!(run(&home, args)["status"], "ok");
    assert_eq!(count(&home, "artifact_snapshots"), 1);
    assert_eq!(count(&home, "provenance_cache"), 0);
    let _ = std::fs::remove_dir_all(home);
}

//! Replays single-request and duplicate-group approval resolution vectors
//! recorded from the original Python implementation (see
//! `testdata/guard_store/record_approval_resolution_vectors.py`). Seeds,
//! results, resolved rows and errors all come from Python, never from Rust
//! output.

use serde_json::{json, Value};

use crate::guard_store_approval_reads::tests::{seed, store_call};
use crate::guard_store_approval_sweep::tests::states;
use crate::guard_store_cmd_vectors_tests::temp_home;

const VECTORS: &str = include_str!("../testdata/guard_store/approval_resolution_vectors.json");

#[test]
fn replays_every_recorded_approval_resolution() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        vectors["schema"],
        "guard-store-approval-resolution-vectors.v1"
    );
    let mut replayed = 0;
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        for (index, call) in scenario["calls"].as_array().unwrap().iter().enumerate() {
            let method = call["method"].as_str().unwrap();
            let label = format!("{name}#{index} {method}");
            let home = temp_home(&format!("approval-resolution-{name}-{index}"));
            let path = home.join("guard.db");
            seed(&path, &vectors, scenario);
            let before = states(&path);
            let actual = store_call(
                &home,
                call["source"].as_str().unwrap(),
                method,
                call["args"].clone(),
            );
            match &call["error"] {
                Value::Null => assert_eq!(actual, Ok(call["result"].clone()), "{label}"),
                error => assert_eq!(
                    actual.map_err(|(_, message)| message),
                    Err(error["message"].as_str().unwrap().to_owned()),
                    "{label}"
                ),
            }
            let changed: Vec<Value> = states(&path)
                .into_iter()
                .filter(|(id, state)| before[id] != *state)
                .map(|(id, state)| json!([id, state[0], state[1], state[2], state[3], state[4]]))
                .collect();
            assert_eq!(Value::Array(changed), call["changed"], "{label}");
            let _ = std::fs::remove_dir_all(&home);
            replayed += 1;
        }
    }
    assert!(replayed >= 80, "replayed {replayed} calls");
}

#[test]
fn refuses_a_duplicate_group_too_large_to_report_before_writing() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let (mut scenario, call) = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|scenario| {
            scenario["calls"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|call| {
                    (call["method"] == "resolve_matching_duplicate_requests"
                        && call["result"].as_array().is_some_and(|ids| !ids.is_empty()))
                    .then(|| (scenario.clone(), call.clone()))
                })
        })
        .unwrap();
    let resolvable = call["result"][0].as_str().unwrap();
    let rows = scenario["rows"].as_array_mut().unwrap();
    let template = rows
        .iter()
        .find(|row| row["request_id"] == resolvable)
        .unwrap()
        .clone();
    for index in 0..600 {
        let mut row = template.clone();
        row["request_id"] = json!(format!("{index:04}-{}", "x".repeat(4096)));
        rows.push(row);
    }
    let home = temp_home("approval-resolution-oversized-group");
    let path = home.join("guard.db");
    seed(&path, &vectors, &scenario);
    let before = states(&path);
    let actual = store_call(
        &home,
        call["source"].as_str().unwrap(),
        "resolve_matching_duplicate_requests",
        call["args"].clone(),
    );
    assert_eq!(
        actual.map_err(|(_, message)| message),
        Err("approval_duplicate_group_too_large".to_owned())
    );
    assert_eq!(states(&path), before);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn duplicate_selection_keeps_order_and_uses_the_group_index() {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "create table approval_requests (
                request_id text primary key, policy_action text not null,
                decision_v2_json text, action_envelope_json text,
                oauth_source text, queue_group_id text, status text not null,
                last_seen_at text
             );
             create index idx_approval_source_group_status
                 on approval_requests(oauth_source, queue_group_id, status);
             create index idx_approval_status_last_seen
                 on approval_requests(status, last_seen_at desc, request_id desc);
             with recursive n(i) as (values(0) union all select i + 1 from n where i < 999)
             insert into approval_requests
                 select printf('other-%04d', i), 'require-reapproval', null, null,
                        null, printf('group-%04d', i), 'pending', 'z' from n;
             insert into approval_requests values
                 ('current', 'require-reapproval', null, null, null, 'group', 'pending', 'z'),
                 ('first', 'require-reapproval', null, null, null, 'group', 'pending', 'z'),
                 ('a', 'require-reapproval', null, null, null, 'group', 'pending', 'a'),
                 ('b', 'require-reapproval', null, null, null, 'group', 'pending', 'a'),
                 ('empty', 'require-reapproval', null, null, null, 'group', 'pending', ''),
                 ('null', 'require-reapproval', null, null, null, 'group', 'pending', null),
                 ('foreign', 'require-reapproval', null, null, 'source', 'group', 'pending', 'z'),
                 ('resolved', 'require-reapproval', null, null, null, 'group', 'resolved', 'z');",
        )
        .unwrap();
    let params = [json!("group"), Value::Null, json!("current")];
    let plan = crate::guard_store_db::query_all(
        &connection,
        &format!("explain query plan {}", super::DUPLICATE_QUERY),
        &params,
    )
    .unwrap();
    assert!(plan
        .iter()
        .any(|row| row["detail"].as_str().is_some_and(|detail| {
            detail.contains("idx_approval_source_group_status")
                && detail.contains("oauth_source=?")
                && detail.contains("queue_group_id=?")
        })));
    let original = super::DUPLICATE_QUERY.replace("+last_seen_at", "last_seen_at");
    for indexed in [true, false] {
        if !indexed {
            connection
                .execute_batch("drop index idx_approval_source_group_status;")
                .unwrap();
        }
        let before = crate::guard_store_db::query_all(&connection, &original, &params).unwrap();
        let after =
            crate::guard_store_db::query_all(&connection, super::DUPLICATE_QUERY, &params).unwrap();
        assert_eq!(before, after);
        assert_eq!(
            after
                .iter()
                .map(|row| row["request_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["first", "b", "a", "empty", "null"]
        );
        let source_params = [json!("group"), json!("source"), json!("current")];
        let source_before =
            crate::guard_store_db::query_all(&connection, &original, &source_params).unwrap();
        let source_after =
            crate::guard_store_db::query_all(&connection, super::DUPLICATE_QUERY, &source_params)
                .unwrap();
        assert_eq!(source_before, source_after);
        assert_eq!(
            source_after
                .iter()
                .map(|row| row["request_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["foreign"]
        );
    }
}

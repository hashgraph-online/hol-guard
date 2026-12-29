use super::*;
use crate::connector_setup::queue_group_id;
use crate::guard_store_db::query_all;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(r#"
create table approval_requests(request_id text primary key, raw_command_text text, queue_group_id text, workspace text, status text, risk_summary text, created_at text, retained text);
create table local_cli_observation(cli_id text, identity_hash text, name text, source_path text, kind text, surface text, interpreter_name text, example_label text);
create table local_cli_grant(cli_id text, identity_hash text, state text);
insert into local_cli_observation values ('cli','0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef','lanectl','/opt/lanectl','executable','cli',null,'lanectl');
insert into local_cli_observation values ('other','other-hash','other','/opt/other','executable','cli',null,'other');
insert into local_cli_observation values ('ignored','ignored-hash','lanectl','/other/lanectl','script','cli',null,'lanectl');
insert into local_cli_grant values ('cli','different-hash','allowed');
insert into local_cli_grant values ('other','other-hash','blocked');
"#).unwrap();
    db
}

fn add(db: &Connection, id: &str, command: &str, risk: &str, workspace: &str, status: &str) {
    db.execute(
        "insert into approval_requests values (?, ?, 'old', ?, ?, ?, '2026-01-01', 'retained')",
        params![id, command, workspace, status, risk],
    )
    .unwrap();
}

fn populate(db: &Connection) {
    for i in 0..201 {
        add(
            db,
            &format!("r{i:03}"),
            "lanectl status",
            RISK[i % 3],
            "/work",
            "pending",
        );
    }
    add(db, "other", "other status", RISK[0], "/work", "pending");
    add(
        db,
        "protected",
        "lanectl status",
        "protected",
        "/work",
        "pending",
    );
    add(db, "done", "lanectl status", RISK[0], "/work", "allowed");
    add(db, "nowork", "lanectl status", RISK[0], "", "pending");
    add(
        db,
        "long",
        &format!("lanectl {}", "x".repeat(4096)),
        RISK[0],
        "/work",
        "pending",
    );
}

fn snapshot(db: &Connection) -> Vec<crate::guard_store_db::Row> {
    query_all(
        db,
        "select * from approval_requests order by request_id",
        &[],
    )
    .unwrap()
}

#[test]
fn actual_dispatch_batches_and_updates_only_the_historical_groups() {
    let mut db = fixture();
    populate(&db);
    let before = snapshot(&db);
    let transaction = db.transaction().unwrap();
    let mut seen = Vec::new();
    assert_eq!(
        run_with(&transaction, true, |request| {
            let rows = request["reviews"].as_array().unwrap();
            seen.push((
                rows.len(),
                rows[0][0].clone(),
                request["observations"].clone(),
                request["decided"].clone(),
            ));
            crate::connector_regroup::dispatch(request).ok()
        })
        .unwrap(),
        201
    );
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[0].0, seen[0].1.as_str()), (200, Some("other")));
    assert_eq!((seen[1].0, seen[1].1.as_str()), (2, Some("r199")));
    assert_eq!(seen[0].2.as_array().unwrap().len(), 2);
    assert_eq!(seen[1].2.as_array().unwrap().len(), 1);
    assert_eq!(seen[0].3, json!([["other", "other-hash"]]));
    assert_eq!(seen[1].3, json!([]));
    let mut expected = before;
    let target = queue_group_id(HASH, "/work", "lanectl status");
    for row in &mut expected {
        if row["request_id"].as_str().unwrap().starts_with('r') {
            row.insert("queue_group_id".to_owned(), json!(target));
        }
    }
    assert_eq!(snapshot(&transaction), expected);
    assert_eq!(regroup(&transaction, true).unwrap(), 0);
    transaction.rollback().unwrap();
    assert!(snapshot(&db)
        .iter()
        .all(|row| row["queue_group_id"] == "old"));
}

#[test]
fn absent_readiness_and_late_unavailable_batch_never_publish_earlier_moves() {
    let mut db = fixture();
    populate(&db);
    let before = snapshot(&db);
    let transaction = db.transaction().unwrap();
    assert_eq!(
        run_with(&transaction, false, |_| panic!("no selected readiness")).unwrap(),
        0
    );
    let mut calls = 0;
    assert_eq!(
        run_with(&transaction, true, |request| {
            calls += 1;
            if calls == 2 {
                None
            } else {
                crate::connector_regroup::dispatch(request).ok()
            }
        })
        .unwrap(),
        0
    );
    assert_eq!(calls, 2);
    assert_eq!(snapshot(&transaction), before);
    transaction.commit().unwrap();
}

#[test]
fn late_sqlite_failure_rolls_back_only_the_regroup_savepoint() {
    let mut db = fixture();
    populate(&db);
    db.execute_batch("create table predecessor(marker integer); create trigger deny_late before update on approval_requests
        when old.request_id = 'r200' begin select raise(abort, 'fixture'); end").unwrap();
    let before = snapshot(&db);
    let transaction = db.transaction().unwrap();
    transaction
        .execute("insert into predecessor values (13)", [])
        .unwrap();
    assert_eq!(regroup(&transaction, true).unwrap(), 0);
    assert_eq!(snapshot(&transaction), before);
    transaction
        .execute("insert into predecessor values (14)", [])
        .unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        db.query_row("select sum(marker) from predecessor", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        27
    );
}

#[test]
fn missing_legacy_tables_and_invalid_text_keep_groups_unchanged() {
    let mut db = fixture();
    add(&db, "valid", "lanectl status", RISK[0], "/work", "pending");
    let transaction = db.transaction().unwrap();
    transaction
        .execute("drop table local_cli_observation", [])
        .unwrap();
    assert_eq!(regroup(&transaction, true).unwrap(), 0);
    transaction.rollback().unwrap();
    let transaction = db.transaction().unwrap();
    transaction.execute("update local_cli_observation set source_path = cast(x'ff' as text) where cli_id = 'cli'", []).unwrap();
    assert_eq!(regroup(&transaction, true).unwrap(), 0);
    assert_eq!(snapshot(&transaction)[0]["queue_group_id"], "old");
    transaction.rollback().unwrap();
}

#[test]
fn malformed_cell_and_row_budget_are_explicit_non_authority_outcomes() {
    let mut db = fixture();
    add(&db, "valid", "lanectl status", RISK[0], "/work", "pending");
    let transaction = db.transaction().unwrap();
    transaction
        .execute(
            "update local_cli_observation set source_path = x'ff' where cli_id = 'cli'",
            [],
        )
        .unwrap();
    assert!(matches!(
        regroup(&transaction, true),
        Err(StoreError::Invalid("legacy_connector_regroup_cell"))
    ));
    assert_eq!(snapshot(&transaction)[0]["queue_group_id"], "old");
    transaction.rollback().unwrap();
    let transaction = db.transaction().unwrap();
    transaction.execute("update local_cli_observation set source_path = printf('%.*c', ?1, 'x') where cli_id = 'cli'",
        [i64::try_from(MAX_BYTES + 1).unwrap()]).unwrap();
    assert_eq!(
        run_with(&transaction, true, |_| panic!("budget exceeded")).unwrap(),
        0
    );
    assert_eq!(snapshot(&transaction)[0]["queue_group_id"], "old");
    transaction.rollback().unwrap();
}

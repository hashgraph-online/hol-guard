use super::*;
use rusqlite::TransactionBehavior;

fn fixture(connection: &Connection) {
    connection.execute_batch(
        "create table schema_migrations(version integer primary key, applied_at text not null);
         create table policy_decisions(harness text, artifact_id text, scope text, source text);
         create table guard_review_outbox_request_sequences(local_request_id text primary key,
            oauth_source text, oauth_subject_hash text, workspace_id text, machine_id text,
            machine_installation_id text);
         create table guard_review_outbox_events(stream_sequence integer primary key,
            oauth_source text, oauth_subject_hash text, workspace_id text, machine_id text,
            machine_installation_id text, next_attempt_at text, occurred_at text,
            attempt_count integer, last_error text, binding_status text, acknowledged_at text,
            quarantine_reason text);
         create table approval_requests(request_id text primary key, created_at text, last_seen_at text);
         create index idx_guard_review_outbox_request on guard_review_outbox_events(stream_sequence);
         create index idx_receipts_harness_artifact on policy_decisions(harness);
         create index idx_evidence_request on policy_decisions(artifact_id);
         create index idx_evidence_identity on policy_decisions(source);
         create index idx_evidence_category_severity on policy_decisions(scope);
         create index idx_unrelated_retained on approval_requests(request_id);
         insert into policy_decisions values ('codex','fixture','artifact','local');
         insert into approval_requests values ('request','2025-01-01','2025-01-02');"
    ).unwrap();
}

fn exists(connection: &Connection, name: &str) -> bool {
    connection
        .prepare("select 1 from sqlite_schema where name=?")
        .unwrap()
        .exists([name])
        .unwrap()
}

fn marker(connection: &Connection, version: i64) -> Option<String> {
    connection
        .query_row(
            "select applied_at from schema_migrations where version=?",
            [version],
            |row| row.get(0),
        )
        .ok()
}

fn migrate_once(connection: &mut Connection, now: &str) -> rusqlite::Result<()> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match migrate(&transaction, &mut || now.to_owned()) {
        Ok(()) => transaction.commit(),
        Err(error) => {
            transaction.rollback()?;
            Err(error)
        }
    }
}

#[test]
fn historical_indexes_are_replaced_once_without_losing_maintenance_state() {
    let mut connection = Connection::open_in_memory().unwrap();
    fixture(&connection);
    statements(&connection, MAINTENANCE).unwrap();
    connection
        .execute_batch(
            "update guard_storage_maintenance set archived_receipts=19,last_run_at='historic',
         last_receipts_archived=7,last_guard_events_deleted=3,last_pages_reclaimed=5;
         insert into schema_migrations values(20,'historic20'),(21,'historic21');",
        )
        .unwrap();
    migrate_once(&mut connection, "upgrade").unwrap();
    for name in [
        "idx_policy_decisions_artifact_harness",
        "idx_policy_decisions_source",
        "idx_guard_review_outbox_request_sequences_binding",
        "idx_guard_review_outbox_unacked_ready",
        "idx_guard_review_outbox_ready_sequence",
        "idx_guard_review_outbox_quarantined_diag",
        "idx_approval_created",
        "idx_approval_last_seen",
        "idx_unrelated_retained",
    ] {
        assert!(exists(&connection, name), "{name}");
    }
    for name in RETIRED {
        assert!(!exists(&connection, name), "{name}");
    }
    let current: (i64, String, i64, i64, i64) = connection
        .query_row(
            "select archived_receipts,last_run_at,last_receipts_archived,
         last_guard_events_deleted,last_pages_reclaimed from guard_storage_maintenance",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(current, (19, "historic".to_owned(), 7, 3, 5));
    assert_eq!(marker(&connection, 20).as_deref(), Some("historic20"));
    assert_eq!(marker(&connection, 21).as_deref(), Some("historic21"));
    assert_eq!(marker(&connection, 35).as_deref(), Some("upgrade"));
    assert_eq!(marker(&connection, 36).as_deref(), Some("upgrade"));
    assert_eq!(
        connection
            .pragma_query_value(None, "analysis_limit", |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Existing marker behavior: do not silently recreate a manually retired
    // index on the idempotent path; unchanged old migration semantics.
    connection
        .execute_batch("drop index idx_approval_created")
        .unwrap();
    migrate_once(&mut connection, "repeat").unwrap();
    assert!(!exists(&connection, "idx_approval_created"));
    assert_eq!(marker(&connection, 36).as_deref(), Some("upgrade"));
}

#[test]
fn fresh_seed_partial_indexes_and_unfiltered_sort_match_declared_predicates() {
    let mut connection = Connection::open_in_memory().unwrap();
    fixture(&connection);
    migrate_once(&mut connection, "fresh").unwrap();
    let initial: (i64, i64, Option<String>) = connection
        .query_row(
            "select singleton,archived_receipts,last_run_at from guard_storage_maintenance",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(initial, (1, 0, None));
    for (name, predicate) in [
        (
            "idx_guard_review_outbox_unacked_ready",
            "where binding_status = 'ready' and acknowledged_at is null",
        ),
        (
            "idx_guard_review_outbox_ready_sequence",
            "where binding_status = 'ready'",
        ),
        (
            "idx_guard_review_outbox_quarantined_diag",
            "where binding_status = 'quarantined'",
        ),
        (
            "idx_policy_decisions_artifact_harness",
            "where scope = 'artifact'",
        ),
    ] {
        let sql: String = connection
            .query_row(
                "select sql from sqlite_schema where name=?",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.ends_with(predicate), "{name}: {sql}");
    }
    for name in ["idx_approval_created", "idx_approval_last_seen"] {
        let sql: String = connection
            .query_row(
                "select sql from sqlite_schema where name=?",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!sql.contains("where"));
    }
    let count: i64 = connection
        .query_row("select count(*) from policy_decisions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn later_index_failure_rolls_back_hot_indexes_markers_and_seed_then_retries() {
    let mut connection = Connection::open_in_memory().unwrap();
    fixture(&connection);
    // The final outbox index references last_seen_at. Remove the column from
    // the synthetic old schema to force a real late SQLite failure.
    connection
        .execute_batch("alter table approval_requests drop column last_seen_at")
        .unwrap();
    assert!(migrate_once(&mut connection, "failed").is_err());
    for version in [20, 21, 35, 36] {
        assert_eq!(marker(&connection, version), None);
    }
    assert!(exists(&connection, "idx_evidence_request"));
    assert!(!exists(&connection, "idx_policy_decisions_source"));
    assert!(!exists(&connection, "guard_storage_maintenance"));
    assert_eq!(
        connection
            .pragma_query_value(None, "analysis_limit", |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
    connection
        .execute_batch("alter table approval_requests add column last_seen_at text")
        .unwrap();
    migrate_once(&mut connection, "retried").unwrap();
    for version in [20, 21, 35, 36] {
        assert_eq!(marker(&connection, version).as_deref(), Some("retried"));
    }
    assert!(!exists(&connection, "idx_evidence_request"));
}

fn sqlite_error(code: i32) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None)
}

#[test]
fn optional_statistics_fallback_and_reset_match_historical_error_scope() {
    let mut calls = Vec::new();
    refresh_with(|sql| {
        calls.push(sql.to_owned());
        match sql {
            "pragma optimize(0x10002)" => Err(sqlite_error(rusqlite::ffi::SQLITE_ERROR)),
            "pragma optimize" => Err(sqlite_error(rusqlite::ffi::SQLITE_BUSY)),
            _ => Ok(()),
        }
    })
    .unwrap();
    assert_eq!(
        calls,
        [
            "pragma analysis_limit = 400",
            "pragma optimize(0x10002)",
            "pragma optimize",
            "pragma analysis_limit = 0"
        ]
    );
    calls.clear();
    let result = refresh_with(|sql| {
        calls.push(sql.to_owned());
        if sql == "pragma optimize(0x10002)" {
            Err(sqlite_error(rusqlite::ffi::SQLITE_CORRUPT))
        } else {
            Ok(())
        }
    });
    assert!(
        matches!(result,Err(rusqlite::Error::SqliteFailure(error,_)) if error.extended_code==rusqlite::ffi::SQLITE_CORRUPT)
    );
    assert_eq!(
        calls,
        [
            "pragma analysis_limit = 400",
            "pragma optimize(0x10002)",
            "pragma analysis_limit = 0"
        ]
    );
    calls.clear();
    refresh_with(|sql| {
        calls.push(sql.to_owned());
        if sql == "pragma analysis_limit = 400" {
            Err(sqlite_error(rusqlite::ffi::SQLITE_READONLY))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(
        calls,
        [
            "pragma analysis_limit = 400",
            "pragma optimize",
            "pragma analysis_limit = 0"
        ]
    );
}

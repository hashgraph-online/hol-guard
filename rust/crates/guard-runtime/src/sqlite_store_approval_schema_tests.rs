use super::*;
use rusqlite::TransactionBehavior;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn prerequisites(connection: &Connection) {
    connection.execute_batch(
        "create table schema_migrations(version integer primary key, applied_at text not null);
         create table sync_state(state_key text primary key, payload_json text not null, updated_at text not null);"
    ).unwrap();
}

fn retired_table(connection: &Connection) {
    connection
        .execute_batch(
            "create table guard_live_request_outbox (
           sequence integer primary key autoincrement, local_request_id text not null,
           changed_at text not null, oauth_source text, oauth_subject_hash text,
           workspace_id text, machine_id text, machine_installation_id text,
           attempt_count integer not null default 0, next_attempt_at text, last_error text
         );",
        )
        .unwrap();
}

fn request(connection: &Connection, id: &str, source: &str, status: &str, reason: Option<&str>) {
    connection
        .execute(
            "insert into approval_requests (
           request_id,harness,artifact_id,artifact_name,artifact_type,artifact_hash,policy_action,
           recommended_scope,changed_fields_json,source_scope,oauth_source,config_path,workspace,
           launch_target,review_command,approval_url,status,reason,created_at,resolved_at,
           scanner_evidence_json,dedupe_count
         ) values (?,'codex','artifact','Synthetic','artifact','hash','review','artifact','[]',
                   'fixture',?,'config','workspace','git status','review','url',?,?,?,'resolved',
                   '[{\"source\":\"observe_mode_inbox\"}]',0)",
            rusqlite::params![id, source, status, reason, NOW],
        )
        .unwrap();
}

fn retired(connection: &Connection, id: &str, source: &str, subject: Option<&str>) {
    connection
        .execute(
            "insert into guard_live_request_outbox
         (local_request_id,changed_at,oauth_source,oauth_subject_hash,workspace_id,machine_id,
          machine_installation_id,attempt_count,next_attempt_at,last_error)
         values (?, ?, ?, ?, 'workspace','machine','installation',3,'later','historic-error')",
            rusqlite::params![id, NOW, source, subject],
        )
        .unwrap();
}

fn all(transaction: &Transaction<'_>) -> StoreResult<i64> {
    base(transaction)?;
    migrate_requests(transaction, &mut || NOW.to_owned())?;
    outbox(transaction, NOW)?;
    after_outbox(transaction, &mut || NOW.to_owned())?;
    reopen_wait_timeout(transaction)?;
    finalize(transaction)
}

fn marker(connection: &Connection, version: i64) -> bool {
    applied(connection, version).unwrap()
}

fn event(connection: &Connection, id: &str) -> Row {
    query_one(
        connection,
        "select * from guard_review_outbox_events where local_request_id=?",
        &[Value::from(id)],
    )
    .unwrap()
    .unwrap()
}

fn assert_digest(row: &Row) {
    let actual = digest(
        string(row, "payload_json").unwrap(),
        &identity(row).unwrap(),
    );
    assert_eq!(row["payload_hash"], Value::from(actual));
}

#[test]
fn complete_approval_phase_preserves_watch_and_reopens_only_old_timeout() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    request(
        &connection,
        "timeout",
        "default",
        "expired",
        Some("Expired after waiting for review."),
    );
    request(
        &connection,
        "superseded",
        "default",
        "expired",
        Some("Superseded by a fresh canonical request."),
    );
    connection
        .execute_batch(
            "create index idx_approval_group_status on approval_requests(queue_group_id,status);",
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let generation = all(&transaction).unwrap();
    transaction.commit().unwrap();
    assert!(generation > 0);
    let timeout = query_one(
        &connection,
        "select * from approval_requests where request_id='timeout'",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(timeout["status"], "pending");
    assert!(timeout["reason"].is_null());
    assert!(timeout["resolved_at"].is_null());
    assert_eq!(timeout["watch_only_observation"], 1);
    assert_eq!(timeout["dedupe_count"], 1);
    assert_eq!(timeout["last_seen_at"], NOW);
    assert!(timeout["action_identity"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(timeout["queue_group_id"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    let superseded = query_one(
        &connection,
        "select * from approval_requests where request_id='superseded'",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(superseded["status"], "expired");
    assert_eq!(
        superseded["reason"],
        "Superseded by a fresh canonical request."
    );
    assert_eq!(superseded["resolved_at"], "resolved");
    let row = event(&connection, "timeout");
    assert_eq!(row["event_type"], "review.request.resolved");
    assert_eq!(row["binding_status"], "quarantined");
    assert_digest(&row);
    assert!(query_one(
        &connection,
        "select 1 from guard_review_outbox_events where local_request_id='superseded'",
        &[]
    )
    .unwrap()
    .is_none());
    let durable_generation = crate::guard_store_op::outbox_generation(&connection).unwrap();
    assert_eq!(durable_generation, generation);
    assert!(!connection
        .prepare("select 1 from sqlite_schema where name='idx_approval_group_status'")
        .unwrap()
        .exists([])
        .unwrap());
    for version in [3, 9, 23, 25] {
        assert!(marker(&connection, version));
    }
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let again = all(&transaction).unwrap();
    transaction.commit().unwrap();
    assert_eq!(again, generation);
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}

#[test]
fn retired_complete_missing_ambiguous_and_incomplete_rows_preserve_order_and_identity() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    request(&connection, "ready", "default", "pending", None);
    request(&connection, "ambiguous", "other", "pending", None);
    request(&connection, "incomplete", "default", "pending", None);
    retired_table(&connection);
    retired(&connection, "ready", "default", Some("subject"));
    retired(&connection, "missing", "default", Some("subject"));
    retired(&connection, "ambiguous", "default", Some("subject"));
    retired(&connection, "incomplete", "default", Some(" \t"));
    // Repeat a retired request: max sequence advances without changing the
    // existing request sequence's stored binding.
    retired(&connection, "ready", "default", Some("another-subject"));
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    let rows = query_all(
        &connection,
        "select * from guard_review_outbox_events order by stream_sequence",
        &[],
    )
    .unwrap();
    assert_eq!(rows.len(), 5);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(
            integer(row, "request_sequence").unwrap(),
            (index + 1) as i64
        );
        assert_eq!(row["attempt_count"], 3);
        assert_eq!(row["next_attempt_at"], "later");
        assert_eq!(row["last_error"], "historic-error");
        assert_eq!(row["event_type"], MIGRATED_EVENT);
        assert_digest(row);
    }
    assert_eq!(rows[0]["binding_status"], "ready");
    assert_eq!(rows[0]["quarantine_reason"], Value::Null);
    assert_eq!(
        rows[1]["quarantine_reason"],
        "retired_request_snapshot_missing"
    );
    assert_eq!(
        rows[2]["quarantine_reason"],
        "retired_request_source_ambiguous"
    );
    assert_eq!(rows[3]["quarantine_reason"], "retired_identity_incomplete");
    let missing: Value = serde_json::from_str(string(&rows[1], "payload_json").unwrap()).unwrap();
    assert_eq!(missing["retiredSequence"], 2);
    assert!(missing.get("requestSnapshot").is_none());
    assert_eq!(
        rows[1]["payload_json"],
        r#"{"eventType":"review.request.snapshot_migrated","localRequestId":"missing","occurredAt":"2025-01-02T00:00:00+00:00","retiredSequence":2,"schema":"guard-cloud-review-event-v2"}"#
    );
    assert_eq!(
        rows[1]["payload_hash"],
        "dec72e3c53de5633391b1688a8074238b8235375060e86a1a559cff95ee02914"
    );
    let ready: Value = serde_json::from_str(string(&rows[0], "payload_json").unwrap()).unwrap();
    assert_eq!(ready["requestSnapshot"]["request_id"], "ready");
    assert_eq!(ready["requestSnapshot"]["oauth_source"], "default");
    let seq = query_one(
        &connection,
        "select * from guard_review_outbox_request_sequences where local_request_id='ready'",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(seq["last_sequence"], 5);
    assert_eq!(seq["oauth_subject_hash"], "subject");
    assert!(!table_exists(&connection, "guard_live_request_outbox").unwrap());
    let generation = crate::guard_store_op::outbox_generation(&connection).unwrap();
    assert_eq!(generation, 5);
    // Removing only the historical marker and rerunning cannot duplicate
    // migrated events; the old table is no longer present.
    connection
        .execute("delete from sync_state where state_key=?", [RETIRED_MARKER])
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, "again").unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        connection
            .query_row(
                "select count(*) from guard_review_outbox_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        5
    );
    assert_eq!(
        crate::guard_store_op::outbox_generation(&connection).unwrap(),
        generation
    );
}

#[test]
fn missing_snapshot_column_keeps_explicit_marker_even_with_identity() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection
        .execute_batch(
            "create table approval_requests(request_id text primary key);
        insert into approval_requests values('incomplete-snapshot');",
        )
        .unwrap();
    retired_table(&connection);
    retired(
        &connection,
        "incomplete-snapshot",
        "default",
        Some("subject"),
    );
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    let row = event(&connection, "incomplete-snapshot");
    assert_eq!(row["binding_status"], "quarantined");
    assert_eq!(
        row["quarantine_reason"],
        "retired_request_snapshot_incomplete"
    );
    let payload: Value = serde_json::from_str(string(&row, "payload_json").unwrap()).unwrap();
    assert!(payload.get("requestSnapshot").is_none());
    assert_digest(&row);
}

#[test]
fn v25_upgrades_old_sequence_columns_and_rehashes_only_when_unapplied() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    connection.execute(sql::APPROVAL_BASE, []).unwrap();
    statements(&connection, sql::OUTBOX).unwrap();
    connection.execute_batch(
        "drop table guard_review_outbox_request_sequences;
         create table guard_review_outbox_request_sequences(
            local_request_id text primary key,last_sequence integer not null,updated_at text not null);
         insert into guard_review_outbox_request_sequences values ('old',3,'historical');
         insert into guard_review_outbox_events(event_id,local_request_id,request_sequence,event_type,
            event_schema_version,payload_json,payload_hash,occurred_at,oauth_source,binding_status)
         values('old-event','old',3,'review.request.created',1,'{}','stale','historical','default','quarantined');"
    ).unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, NOW).unwrap();
    transaction.commit().unwrap();
    let row = event(&connection, "old");
    assert_digest(&row);
    for name in BINDING {
        assert!(has_column(&connection, "guard_review_outbox_request_sequences", name).unwrap());
    }
    connection
        .execute(
            "update guard_review_outbox_events set payload_hash='deliberately-unchanged'",
            [],
        )
        .unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    outbox(&transaction, "later").unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        event(&connection, "old")["payload_hash"],
        "deliberately-unchanged"
    );
    assert_eq!(
        connection
            .query_row(
                "select applied_at from schema_migrations where version=25",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        NOW
    );
}

#[path = "sqlite_store_approval_schema_failure_tests.rs"]
mod failure_tests;

#[test]
fn fresh_outbox_refuses_retired_table_before_declaring_or_moving_rows() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    retired_table(&connection);
    retired(&connection, "old", "default", Some("subject"));
    let transaction = connection.transaction().unwrap();
    base(&transaction).unwrap();
    assert!(outbox_fresh(&transaction, NOW).is_err());
    assert!(!table_exists(&transaction, "guard_review_outbox_events").unwrap());
    assert_eq!(
        transaction
            .query_row(
                "select local_request_id from guard_live_request_outbox",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "old"
    );
    assert!(!applied(&transaction, 25).unwrap());
    transaction.rollback().unwrap();
}

#[test]
fn fresh_outbox_finalizer_refuses_existing_event_and_nonzero_wake() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    let transaction = connection.transaction().unwrap();
    base(&transaction).unwrap();
    migrate_requests(&transaction, &mut || NOW.to_owned()).unwrap();
    outbox_fresh(&transaction, NOW).unwrap();
    assert_eq!(finalize_fresh(&transaction).unwrap(), 0);
    transaction
        .execute("update guard_review_outbox_wake_state set generation=2", [])
        .unwrap();
    assert!(finalize_fresh(&transaction).is_err());
    assert_eq!(
        crate::guard_store_op::outbox_generation(&transaction).unwrap(),
        2
    );
    request(&transaction, "new", "default", "pending", None);
    assert!(finalize_fresh(&transaction).is_err());
    assert_eq!(event(&transaction, "new")["payload_hash"], Value::from(""));
    transaction.rollback().unwrap();
}

#[test]
fn fresh_request_phase_refuses_historical_rows_without_reclassification() {
    let mut db = Connection::open_in_memory().unwrap();
    prerequisites(&db);
    let transaction = db.transaction().unwrap();
    base(&transaction).unwrap();
    request(
        &transaction,
        "old",
        "default",
        "expired",
        Some("Expired after waiting for review."),
    );
    assert!(migrate_requests_fresh(&transaction, &mut || NOW.to_owned()).is_err());
    assert!(!applied(&transaction, 23).unwrap());
    assert!(!applied(&transaction, 3).unwrap());
    assert_eq!(
        transaction
            .query_row(
                "select status from approval_requests where request_id='old'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "expired"
    );
    transaction.rollback().unwrap();
}

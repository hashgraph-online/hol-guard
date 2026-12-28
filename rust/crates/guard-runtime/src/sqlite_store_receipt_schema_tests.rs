use super::*;
use rusqlite::TransactionBehavior;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn prerequisites(connection: &Connection) {
    connection.execute_batch(
        "create table schema_migrations (version integer primary key, applied_at text not null);
         create table sync_state (state_key text primary key, payload_json text, updated_at text);
         create table approval_requests (request_id text primary key, status text,
           resolution_action text, resolved_at text, policy_action text,
           decision_v2_json text, action_envelope_json text);",
    ).unwrap();
}

fn all(transaction: &Transaction<'_>, now: &str) -> rusqlite::Result<()> {
    base(transaction)?;
    native_base(transaction)?;
    binding(transaction, now)?;
    migrate_receipts(transaction, &mut || now.to_owned())?;
    rollups(transaction, &mut || now.to_owned())
}

fn markers(connection: &Connection) -> Vec<i64> {
    connection
        .prepare("select version from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn legacy(connection: &Connection) {
    connection
        .execute_batch(
            "create table runtime_receipts (
           receipt_id text primary key, harness text not null, artifact_id text not null,
           artifact_hash text not null, policy_decision text not null,
           changed_capabilities_json text not null, provenance_summary text not null,
           user_override text, artifact_name text, source_scope text, timestamp text not null,
           action_envelope_json text);
         insert into runtime_receipts
           (rowid, receipt_id, harness, artifact_id, artifact_hash, policy_decision,
            changed_capabilities_json, provenance_summary, timestamp, action_envelope_json)
         values (42, 'receipt', 'codex', 'synthetic', 'hash', 'warn', '[]', 'fixture',
           '2025-01-01', '{\"legacy\":true}');",
        )
        .unwrap();
    let old_native = sql::NATIVE[0].replace(&format!("{},", sql::BINDING_COLUMN), "");
    connection.execute(&old_native, []).unwrap();
    connection
        .execute(
            "insert into native_hook_decision_receipts
           (decision_id,schema,version,authority,request_id,request_digest,harness,event_name,
            payload_kind,policy_generation,decision,model_output_action,reason_code,
            workspace_bound,source_ref_external_allowed,observe_mode,recorded_at)
         values ('synthetic','guard-native-hook-decision-receipt.v1',1,'rust','request','digest',
            'codex','PreToolUse','fixture',1,'deny','deny','reason',1,0,0,?1)",
            [NOW],
        )
        .unwrap();
    connection
        .execute("insert into schema_migrations values (26, 'historic')", [])
        .unwrap();
}

#[test]
fn fresh_receipt_schema_is_idempotent_and_tracks_dirty_authority() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    for now in [NOW, "later"] {
        (connection, ()) =
            with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
                all(transaction, now)
            })
            .unwrap();
    }
    assert_eq!(markers(&connection), [5, 6, 16, 26, 28, 29]);
    let pending: String = connection
        .query_row(
            "select updated_at from sync_state where state_key='receipt_rollups_rebuild_pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(pending, NOW);
    connection
        .execute_batch(
            "insert into runtime_receipts
           (receipt_id,harness,artifact_id,artifact_hash,policy_decision,
            changed_capabilities_json,provenance_summary,timestamp,approval_request_id)
         values ('fresh','codex','fixture','hash','warn','[]','fixture','2025-01-01','approval');
         update receipt_rollup_actions set dirty=0;
         insert into approval_requests (request_id,status) values ('approval','pending');",
        )
        .unwrap();
    let dirty: i64 = connection
        .query_row(
            "select dirty from receipt_rollup_actions where receipt_id='fresh'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dirty, 1);
    connection
        .execute_batch(
            "update receipt_rollup_actions set dirty=0;
                              update approval_requests set status='pending'",
        )
        .unwrap();
    let dirty: i64 = connection
        .query_row(
            "select dirty from receipt_rollup_actions where receipt_id='fresh'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dirty, 0);
}

#[test]
fn historical_receipts_preserve_rowid_envelope_and_absent_proof() {
    for prior in [false, true] {
        historical_receipts_with_fk_mode(prior);
    }
}

fn historical_receipts_with_fk_mode(prior: bool) {
    let connection = Connection::open_in_memory().unwrap();
    set_foreign_keys(&connection, prior).unwrap();
    prerequisites(&connection);
    legacy(&connection);
    connection.execute(sql::ENVELOPE, []).unwrap();
    connection
        .execute_batch(
            "insert into runtime_receipts
           (rowid, receipt_id, harness, artifact_id, artifact_hash, policy_decision,
            changed_capabilities_json, provenance_summary, timestamp, action_envelope_json)
         values (43, 'existing-envelope', 'codex', 'synthetic', 'hash', 'warn',
                 '[]', 'fixture', '2025-01-01', '{\"old\":true}');
         insert into runtime_receipt_envelopes values
           ('existing-envelope', '{ \"new\": true }', '{ \"redacted\": true }');
         insert into schema_migrations values (28, 'historic-binding'), (29, 'historic-prompt');",
        )
        .unwrap();
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            all(transaction, NOW)
        })
        .unwrap();
    assert_eq!(foreign_keys(&connection).unwrap(), prior);
    let received: (i64, String, Option<String>, Option<String>) = connection
        .query_row(
            "select rowid, policy_decision, approval_request_id, raw_command_text
         from runtime_receipts where receipt_id='receipt'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(received, (42, "warn".to_owned(), None, None));
    assert!(!has_column(&connection, "runtime_receipts", "action_envelope_json").unwrap());
    let envelope: (String, String) = connection
        .query_row(
            "select envelope_full_json,envelope_redacted_json from runtime_receipt_envelopes
         where receipt_id='receipt'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(envelope, ("{\"legacy\":true}".to_owned(), "{}".to_owned()));
    // The previously enabled mode still enforces the normal resident FK.
    let orphan = connection.execute(
        "insert into runtime_receipt_envelopes values ('missing', null, '{}')",
        [],
    );
    assert_eq!(orphan.is_err(), prior);
    if !prior {
        connection
            .execute(
                "delete from runtime_receipt_envelopes where receipt_id='missing'",
                [],
            )
            .unwrap();
    }
    let binding: Option<String> = connection.query_row(
        "select command_extensions_json from native_hook_decision_receipts where decision_id='synthetic'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(binding, None);
    let existing: (String, String) = connection
        .query_row(
            "select envelope_full_json, envelope_redacted_json from runtime_receipt_envelopes
         where receipt_id='existing-envelope'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        existing,
        (
            "{ \"new\": true }".to_owned(),
            "{ \"redacted\": true }".to_owned()
        )
    );
    let stable_markers: Vec<String> = connection
        .prepare(
            "select applied_at from schema_migrations where version in (26,28,29) order by version",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        stable_markers,
        ["historic", "historic-binding", "historic-prompt"]
    );

    let historic: String = connection
        .query_row(
            "select applied_at from schema_migrations where version=26",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(historic, "historic");
    assert_eq!(markers(&connection), [5, 6, 16, 26, 28, 29]);
    assert!(connection
        .execute(
            "update native_hook_decision_receipts set command_extensions_json='x'",
            []
        )
        .is_err());
}

// Keep a second independent connection to the same synthetic in-memory
// database so error/unwind tests can inspect rollback after the owned
// migration connection is irrevocably dropped. FK mode is per connection.
fn paired(name: &str) -> (Connection, Connection) {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = format!("file:{name}?mode=memory&cache=shared");
    (
        Connection::open_with_flags(&uri, flags).unwrap(),
        Connection::open_with_flags(&uri, flags).unwrap(),
    )
}

fn legacy_unchanged(connection: &Connection) {
    assert_eq!(markers(connection), [26]);
    assert!(has_column(connection, "runtime_receipts", "action_envelope_json").unwrap());
    assert!(!has_column(
        connection,
        "native_hook_decision_receipts",
        "command_extensions_json"
    )
    .unwrap());
    assert!(!connection
        .prepare("select 1 from sqlite_schema where name='runtime_receipt_envelopes'")
        .unwrap()
        .exists([])
        .unwrap());
}

#[test]
fn late_failure_rolls_back_receipt_table_and_markers_then_retry_succeeds() {
    let (keeper, connection) = paired("receipt-schema-late-failure");
    prerequisites(&connection);
    legacy(&connection);
    // Force a real late rebuild-request failure, after all preceding DDL/DML.
    connection
        .execute_batch(
            "drop table sync_state; create table sync_state (state_key text primary key)",
        )
        .unwrap();
    set_foreign_keys(&connection, true).unwrap();
    set_foreign_keys(&keeper, true).unwrap();
    assert!(
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| all(
            transaction,
            NOW
        ))
        .is_err()
    );
    assert!(foreign_keys(&keeper).unwrap());
    legacy_unchanged(&keeper);
    keeper
        .execute_batch(
            "alter table sync_state add column payload_json text;
         alter table sync_state add column updated_at text;",
        )
        .unwrap();
    let (keeper, ()) =
        with_schema_transaction::<_, rusqlite::Error>(keeper, |transaction| all(transaction, NOW))
            .unwrap();
    assert!(foreign_keys(&keeper).unwrap());
    assert_eq!(markers(&keeper), [5, 6, 16, 26, 28, 29]);
}

#[test]
fn unwind_drops_owned_bootstrap_connection_and_rolls_back() {
    let (keeper, connection) = paired("receipt-schema-unwind");
    prerequisites(&connection);
    legacy(&connection);
    set_foreign_keys(&connection, true).unwrap();
    set_foreign_keys(&keeper, true).unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _ = with_schema_transaction::<(), rusqlite::Error>(connection, |transaction| {
            all(transaction, NOW)?;
            panic!("synthetic failure after schema changes");
        });
    }));
    assert!(unwind.is_err());
    assert!(foreign_keys(&keeper).unwrap());
    legacy_unchanged(&keeper);
    let (keeper, ()) =
        with_schema_transaction::<_, rusqlite::Error>(keeper, |transaction| all(transaction, NOW))
            .unwrap();
    assert!(foreign_keys(&keeper).unwrap());
    assert_eq!(markers(&keeper), [5, 6, 16, 26, 28, 29]);
}

#[test]
fn warn_rollup_rebuild_preserves_existing_aggregate_until_resident_replays() {
    let connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            all(transaction, NOW)
        })
        .unwrap();
    connection
        .execute_batch(
            "insert into receipt_aggregate_totals (totals_key,total,allowed,reviewed)
         values ('global',7,3,4);
         delete from schema_migrations where version=16;
         delete from sync_state where state_key='receipt_rollups_rebuild_pending';",
        )
        .unwrap();
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            rollups(transaction, &mut || "upgrade".to_owned())
        })
        .unwrap();
    let totals: (i64,i64,i64) = connection.query_row(
        "select total, allowed, reviewed from receipt_aggregate_totals where totals_key='global'",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).unwrap();
    assert_eq!(totals, (7, 3, 4));
    assert!(applied(&connection, 16).unwrap());
    let pending: String = connection
        .query_row(
            "select updated_at from sync_state where state_key='receipt_rollups_rebuild_pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(pending, "upgrade");
}

#[test]
fn receipt_migration_refuses_fk_on_before_changing_legacy_columns() {
    let mut connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    legacy(&connection);
    set_foreign_keys(&connection, true).unwrap();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(migrate_receipts(&transaction, &mut || NOW.to_owned()).is_err());
    assert!(foreign_keys(&transaction).unwrap());
    assert!(!has_column(&transaction, "runtime_receipts", "approval_request_id").unwrap());
    assert_eq!(markers(&transaction), [26]);
    transaction.rollback().unwrap();
    assert!(foreign_keys(&connection).unwrap());
}

#[test]
fn bootstrap_refuses_to_change_fk_mode_inside_existing_transaction() {
    let (keeper, connection) = paired("receipt-schema-open-transaction");
    prerequisites(&connection);
    set_foreign_keys(&connection, true).unwrap();
    set_foreign_keys(&keeper, true).unwrap();
    connection
        .execute_batch("begin immediate; create table uncommitted (id integer)")
        .unwrap();
    assert!(
        with_schema_transaction::<(), rusqlite::Error>(connection, |_| panic!("must not dispatch"))
            .is_err()
    );
    assert!(foreign_keys(&keeper).unwrap());
    assert!(!keeper
        .prepare("select 1 from sqlite_schema where name='uncommitted'")
        .unwrap()
        .exists([])
        .unwrap());
}

#[test]
fn existing_v6_pending_payload_and_historical_clock_are_preserved() {
    let connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            base(transaction)?;
            native_base(transaction)?;
            binding(transaction, "binding")?;
            let mut ticks = [
                "v5-marker",
                "v6-request",
                "v6-marker",
                "v16-request",
                "v16-marker",
            ]
            .into_iter();
            let mut clock = || ticks.next().unwrap().to_owned();
            migrate_receipts(transaction, &mut clock)?;
            rollups(transaction, &mut clock)?;
            Ok(())
        })
        .unwrap();
    let recorded: Vec<(i64, String)> = connection.prepare(
        "select version,applied_at from schema_migrations where version in (5,6,16,28) order by version"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(
        recorded,
        [
            (5, "v5-marker".to_owned()),
            (6, "v6-marker".to_owned()),
            (16, "v16-marker".to_owned()),
            (28, "binding".to_owned())
        ]
    );
    let initial_pending: String = connection
        .query_row(
            "select updated_at from sync_state where state_key='receipt_rollups_rebuild_pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(initial_pending, "v16-request");
    connection
        .execute_batch(
            "delete from schema_migrations where version=16;
         update sync_state set payload_json='{ \"existing\": true }'
         where state_key='receipt_rollups_rebuild_pending';",
        )
        .unwrap();
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            let mut ticks = ["new-request", "new-marker"].into_iter();
            rollups(transaction, &mut || ticks.next().unwrap().to_owned())
        })
        .unwrap();
    let pending: (String, String) = connection.query_row(
        "select payload_json,updated_at from sync_state where state_key='receipt_rollups_rebuild_pending'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(
        pending,
        (
            "{ \"existing\": true }".to_owned(),
            "new-request".to_owned()
        )
    );
    let marker: String = connection
        .query_row(
            "select applied_at from schema_migrations where version=16",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(marker, "new-marker");
}

#[test]
fn fresh_receipt_phase_refuses_legacy_copy_and_preserves_original_row() {
    let connection = Connection::open_in_memory().unwrap();
    prerequisites(&connection);
    legacy(&connection);
    let (connection, ()) =
        with_schema_transaction::<_, rusqlite::Error>(connection, |transaction| {
            assert!(migrate_receipts_fresh(transaction, &mut || NOW.to_owned()).is_err());
            Ok(())
        })
        .unwrap();
    let row: (i64, String) = connection
        .query_row(
            "select rowid, action_envelope_json from runtime_receipts",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, (42, "{\"legacy\":true}".to_owned()));
    assert_eq!(markers(&connection), [26]);
}

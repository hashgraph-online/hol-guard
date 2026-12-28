use super::*;
use crate::sqlite_store_receipt_schema as receipt;
use rusqlite::Connection;

fn base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    before_receipts(transaction)?;
    receipt::base(transaction)?;
    after_receipts(transaction)?;
    connect_base(transaction)?;
    cache_base(transaction)?;
    threat_matches_base(transaction)?;
    receipt::native_base(transaction)
}

fn complete(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    base(transaction)?;
    cache_indexes(transaction, now)?;
    policy_columns_and_indexes(transaction)?;
    attachments_and_device(transaction, now)?;
    final_marker(transaction, now)
}

fn rows(connection: &Connection, query: &str) -> Vec<(i64, String)> {
    connection
        .prepare(query)
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn device(connection: &Connection) -> (String, String, String, String) {
    connection
        .query_row(
            "select installation_id, device_label, created_at, updated_at from guard_devices
             where device_key = 'local-device'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
}

#[test]
fn general_fresh_order_clock_and_idempotence() {
    let mut tick = 0;
    let (connection, ()) =
        receipt::with_schema_transaction(Connection::open_in_memory().unwrap(), |transaction| {
            complete(transaction, &mut || {
                tick += 1;
                format!("clock-{tick}")
            })
        })
        .unwrap();
    assert_eq!(tick, 5);
    let initial = device(&connection);
    assert_eq!(initial.0.len(), 32);
    assert!(initial
        .0
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    assert_eq!(&initial.0[12..13], "4");
    assert!(matches!(&initial.0[16..17], "8" | "9" | "a" | "b"));
    assert_eq!(
        (&initial.1[..], &initial.2[..], &initial.3[..]),
        ("Local machine", "clock-4", "clock-4")
    );
    let markers = rows(&connection,
        "select version, applied_at from schema_migrations where version in (2,4,7,8) order by version");
    assert_eq!(
        markers,
        vec![
            (2, "clock-5".into()),
            (4, "clock-1".into()),
            (7, "clock-2".into()),
            (8, "clock-3".into())
        ]
    );
    let schema = rows(
        &connection,
        "select rowid, name from sqlite_schema order by rowid",
    );
    let position = |name: &str| {
        schema
            .iter()
            .position(|(_, actual)| actual == name)
            .unwrap()
    };
    assert!(position("policy_decisions") < position("runtime_receipts"));
    assert!(position("runtime_receipts") < position("publisher_cache"));
    assert!(position("publisher_cache") < position("schema_migrations"));
    assert!(position("schema_migrations") < position("guard_connect_states"));
    assert!(position("guard_connect_states") < position("guard_connect_requests"));
    assert!(position("guard_connect_requests") < position("guard_supply_chain_bundle_cache"));
    assert!(position("guard_threat_intel_bundles") < position("guard_threat_intel_matches"));
    assert!(position("guard_threat_intel_matches") < position("native_hook_decision_receipts"));
    let (connection, ()) = receipt::with_schema_transaction(connection, |transaction| {
        complete(transaction, &mut || {
            panic!("existing device and markers must not sample clock")
        })
    })
    .unwrap();
    assert_eq!(device(&connection), initial);
    assert_eq!(
        rows(
            &connection,
            "select rowid, name from sqlite_schema order by rowid"
        ),
        schema
    );
    assert_eq!(rows(&connection,
        "select version, applied_at from schema_migrations where version in (2,4,7,8) order by version"), markers);
}

#[test]
fn general_legacy_columns_preserve_unsigned_rows_and_existing_device() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(
        "create table policy_decisions (
            decision_id integer primary key autoincrement, harness text not null,
            scope text not null, artifact_id text, workspace text, action text not null,
            reason text, updated_at text not null);
         insert into policy_decisions values (81,'test','artifact','item',null,'review','old','before');
         create table guard_client_attachments (
            client_id text primary key, surface text not null, session_id text,
            metadata_json text not null default '{}', attached_at text not null, last_seen_at text not null);
         insert into guard_client_attachments values ('client','cli',null,'{}','before','before');
         create table guard_devices (
            device_key text primary key, installation_id text not null, device_label text not null,
            created_at text not null, updated_at text not null);
         insert into guard_devices values ('local-device','old-install','custom','created','updated');
         create table schema_migrations (version integer primary key, applied_at text not null);
         insert into schema_migrations values (4,'legacy'),(999,'future');"
    ).unwrap();
    let (connection, ()) = receipt::with_schema_transaction(connection, |transaction| {
        complete(transaction, &mut || "new".into())
    })
    .unwrap();
    assert_eq!(
        device(&connection),
        (
            "old-install".into(),
            "custom".into(),
            "created".into(),
            "updated".into()
        )
    );
    assert_eq!(rows(&connection, "select version, applied_at from schema_migrations where version in (4,999) order by version"),
        vec![(4,"legacy".into()),(999,"future".into())]);
    let policy: (i64,String,String,Option<String>,Option<i64>) = connection.query_row(
        "select decision_id, action, source, payload_mac, integrity_generation from policy_decisions",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
    ).unwrap();
    assert_eq!(policy, (81, "review".into(), "local".into(), None, None));
    let lease: (String, Option<String>) = connection
        .query_row(
            "select lease_id, lease_expires_at from guard_client_attachments",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(lease, (String::new(), None));
    let revision = || {
        connection
            .query_row(
                "select revision from guard_approval_authority_revision",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(revision(), 0);
    connection
        .execute(
            "update policy_decisions set reason='synthetic' where decision_id=81",
            [],
        )
        .unwrap();
    assert_eq!(revision(), 1);
    connection
        .execute("delete from policy_decisions where decision_id=81", [])
        .unwrap();
    assert_eq!(revision(), 2);
}

#[test]
fn general_late_failure_rolls_back_base_and_markers() {
    let mut connection = Connection::open_in_memory().unwrap();
    let transaction = connection.transaction().unwrap();
    base(&transaction).unwrap();
    cache_indexes(&transaction, &mut || "new".into()).unwrap();
    // A late failure is not a committed prefix; the owning engine rolls back.
    transaction
        .execute("drop table guard_client_attachments", [])
        .unwrap();
    assert!(attachments_and_device(&transaction, &mut || "new".into()).is_err());
    transaction.rollback().unwrap();
    assert_eq!(
        connection
            .query_row("select count(*) from sqlite_schema", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn shared_schema_statements_stop_at_first_error_and_keep_exact_column_probe() {
    let mut connection = Connection::open_in_memory().unwrap();
    let transaction = connection.transaction().unwrap();
    let error = statements(
        &transaction,
        &[
            "create table fixture (exact_name text)",
            "insert into fixture values ('first')",
            "insert into missing_table values ('failure')",
            "insert into fixture values ('never')",
        ],
    )
    .unwrap_err();
    assert!(matches!(error, rusqlite::Error::SqliteFailure(..)));
    assert!(has_column(&transaction, "fixture", "exact_name").unwrap());
    assert!(!has_column(&transaction, "fixture", "EXACT_NAME").unwrap());
    assert!(!has_column(&transaction, "missing_table", "exact_name").unwrap());
    assert_eq!(
        transaction
            .query_row("select count(*) from fixture", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    transaction.rollback().unwrap();
    assert!(!has_column(&connection, "fixture", "exact_name").unwrap());
}
